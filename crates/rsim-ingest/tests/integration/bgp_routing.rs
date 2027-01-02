//! The BGP calculation of the estate on the synthetic NX-OS switch n1 and
//! the IOS-XR routers x1, x2 and x3 of `tests/fixtures/bgp/`:
//!
//! | Session | Kind |
//! |---|---|
//! | n1 198.51.100.1 to x1 198.51.100.2 | eBGP, AS 64501 to AS 64502 |
//! | x1 192.0.2.1 to x2 192.0.2.2 | iBGP over the loopbacks and OSPF, x2 a client of the reflector x1 |
//! | x1 192.0.2.1 to x3 192.0.2.3 | iBGP over the loopbacks and OSPF, x3 a client of the reflector x1 |
//! | n1 203.0.113.1 to 203.0.113.2 | eBGP to a peer outside the twin, AS 64499 |
//!
//! n1 originates 203.0.113.64/26 and 203.0.113.128/26, and x2 originates
//! 192.0.2.64/27 and 203.0.113.128/26. The import policy of x1 from n1 sets
//! the local preference 200 for 203.0.113.128/26. The collected route of
//! 198.51.100.128/25 of n1 comes from the peer outside the twin, and the
//! tables of that peer in `n1-routes.json` hold it and 192.0.2.128/25,
//! which the import policy of n1 denies.

mod backup_coverage;
mod communities;
mod import_scope;
mod independent_rounds;
mod multihop;
mod multihop_scope;
mod qualifications;
mod route_evidence;
mod session_lifecycle;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{Header, PROTO_TCP};
use rsim_engine::{Answer, Executor, Query};
use rsim_functions::{RouteKind, RouteProtocol};
use rsim_guard::Category;
use rsim_ingest::bgp::Collected as Section;
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Estate, Input, Reused, assemble, assemble_with};

use delta::assemble_scenario;
use rsim_ingest::scenario::{GUARD_MISMATCH, Layer, SourcePatch};
use rsim_test_support::delta;

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/bgp/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap()
}

/// The collected route rows of n1: the prefix, the protocol, the next hop
/// and the interface.
type Row = (
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
);

const N1_ROUTES: &[Row] = &[
    ("198.51.100.0/30", "direct", None, Some("Ethernet1/1")),
    ("198.51.100.1/32", "local", None, Some("Ethernet1/1")),
    ("203.0.113.0/30", "direct", None, Some("Ethernet1/2")),
    ("203.0.113.1/32", "local", None, Some("Ethernet1/2")),
    ("203.0.113.64/26", "direct", None, Some("Ethernet1/3")),
    ("203.0.113.65/32", "local", None, Some("Ethernet1/3")),
    ("203.0.113.128/26", "static", None, Some("Null0")),
    (
        "192.0.2.64/27",
        "bgp-64501",
        Some("198.51.100.2"),
        Some("Ethernet1/1"),
    ),
    (
        "198.51.100.128/25",
        "bgp-64501",
        Some("203.0.113.2"),
        Some("Ethernet1/2"),
    ),
];

fn inputs_with(n1: &str, x1: &str) -> Vec<Input> {
    let routes = N1_ROUTES
        .iter()
        .enumerate()
        .map(|(i, (prefix, protocol, hop, iface))| RouteRow {
            vrf: "default".into(),
            prefix: (*prefix).into(),
            protocol: (*protocol).into(),
            selected: true,
            next_hop: hop.map(Into::into),
            interface: iface.map(Into::into),
            kind: None,
            active: None,
            span: row_span("n1", "routes", "b1", i as u64),
            distance: None,
            metric: None,
        })
        .collect();
    let mut out = vec![Input::Nxos {
        name: "n1".into(),
        config: n1.as_bytes().to_vec(),
        file: "n1/config".into(),
        collected: Collected {
            routes,
            ..Collected::default()
        },
        sections: BTreeMap::new(),
    }];
    for x in ["x1", "x2", "x3"] {
        let config = if x == "x1" {
            x1.to_string()
        } else {
            fixture(&format!("{x}-config.txt"))
        };
        out.push(Input::Iosxr {
            name: x.into(),
            config: config.into_bytes(),
            file: format!("{x}/config"),
            collected: Collected::default(),
            sections: BTreeMap::from([(
                "rib".to_string(),
                (
                    fixture(&format!("{x}-rib.txt")).into_bytes(),
                    format!("{x}/rib"),
                ),
            )]),
        });
    }
    out
}

fn inputs() -> Vec<Input> {
    inputs_with(&fixture("n1-config.txt"), &fixture("x1-config.txt"))
}

/// The guard row of `prefix` of `device`: the category, the reason and the
/// next hops of the computed route.
fn row(e: &Estate, device: &str, prefix: &str) -> (Category, String, Vec<String>) {
    let r = e.guard[device]
        .iter()
        .find(|r| r.vrf == "default" && r.prefix.to_string() == prefix)
        .unwrap_or_else(|| panic!("{device} {prefix} not in {:#?}", e.guard[device]));
    (
        r.category,
        r.reason.clone(),
        r.computed
            .as_ref()
            .map(|v| v.next_hops.clone())
            .unwrap_or_default(),
    )
}

/// The inputs with the config and the route table of x2 changed by `config`
/// and `rib`.
fn inputs_x2(config: impl Fn(String) -> String, rib: impl Fn(String) -> String) -> Vec<Input> {
    let mut out = inputs();
    for i in &mut out {
        if let Input::Iosxr {
            name,
            config: c,
            sections,
            ..
        } = i
            && name == "x2"
        {
            *c = config(String::from_utf8(c.clone()).unwrap()).into_bytes();
            let r = sections.get_mut("rib").unwrap();
            r.0 = rib(String::from_utf8(r.0.clone()).unwrap()).into_bytes();
        }
    }
    out
}

/// The computed route of `prefix` of `device`, with its kind.
fn computed(e: &Estate, device: &str, prefix: &str) -> Option<String> {
    e.guard[device]
        .iter()
        .find(|r| r.vrf == "default" && r.prefix.to_string() == prefix)
        .and_then(|r| r.computed.as_ref())
        .map(|v| v.kind.clone())
}

#[test]
fn unchanged_ospf_inputs_keep_the_same_routes_and_placement() {
    // All three XR loopbacks are reachable. Without the BGP processes
    // this estate has no route to feed back into redistribution.
    let mut devices = inputs();
    devices.retain_mut(|input| {
        let Input::Iosxr { config, .. } = input else {
            return false;
        };
        let text = std::str::from_utf8(config).unwrap();
        let (ospf, _) = text.split_once("router bgp").unwrap();
        *config = format!("{ospf}end\n").into_bytes();
        true
    });
    #[cfg(feature = "routing-metrics")]
    rsim_ingest::routing_metrics::take();
    let snapshot = assemble(devices.clone());
    #[cfg(feature = "routing-metrics")]
    {
        let work = rsim_ingest::routing_metrics::take();
        assert_eq!((work.ospf_runs, work.ospf_repeated), (1, 1));
    }
    for (device, route) in [
        ("x1", "192.0.2.2/32"),
        ("x2", "192.0.2.3/32"),
        ("x3", "192.0.2.1/32"),
    ] {
        assert_eq!(computed(&snapshot, device, route).as_deref(), Some("ospf"));
    }
    let fresh = assemble(devices);
    assert_eq!(snapshot.guard, fresh.guard);
    assert_eq!(snapshot.ospf_guard, fresh.ospf_guard);
    assert_eq!(snapshot.ospf_contradicted, fresh.ospf_contradicted);
    assert_eq!(snapshot.notes, fresh.notes);
}

#[test]
fn a_collected_default_route_of_an_ios_xr_router_is_originated_into_ospf() {
    crate::cases::check!(
        a_collected_default_route_of_an_ios_xr_router_is_originated_into_ospf_case,
        a_host_prefix_of_a_loopback_is_redistributed_as_a_connected_route,
    );
}

fn a_collected_default_route_of_an_ios_xr_router_is_originated_into_ospf_case() {
    let e = assemble(inputs_x2(
        |c| {
            c.replace(
                " router-id 192.0.2.2\n",
                " router-id 192.0.2.2\n default-information originate\n",
            )
        },
        |r| {
            r.replace(
                "O    192.0.2.1/32",
                "S*   0.0.0.0/0 [1/0] via 198.51.100.5, 1d00h\nO    192.0.2.1/32",
            )
        },
    ));
    assert_eq!(computed(&e, "x1", "0.0.0.0/0").as_deref(), Some("ospf"));
    assert_eq!(
        row(&e, "x1", "0.0.0.0/0").2,
        ["198.51.100.6@TenGigE0/0/0/1"]
    );
    let without = assemble(inputs_x2(
        |c| c,
        |r| {
            r.replace(
                "O    192.0.2.1/32",
                "S*   0.0.0.0/0 [1/0] via 198.51.100.5, 1d00h\nO    192.0.2.1/32",
            )
        },
    ));
    assert_eq!(computed(&without, "x1", "0.0.0.0/0"), None);
}

fn a_host_prefix_of_a_loopback_is_redistributed_as_a_connected_route() {
    let e = assemble(inputs_x2(
        |c| {
            c.replace(" router-id 192.0.2.2\n", " router-id 192.0.2.2\n redistribute connected\n")
                .replace(
                    "router ospf CORE",
                    "interface Loopback3\n ipv4 address 203.0.113.200 255.255.255.255\n!\nrouter ospf CORE",
                )
        },
        |r| r,
    ));
    assert_eq!(
        computed(&e, "x1", "203.0.113.200/32").as_deref(),
        Some("ospf")
    );
    assert_eq!(
        row(&e, "x1", "203.0.113.200/32").2,
        ["198.51.100.6@TenGigE0/0/0/1"]
    );
    let without = assemble(inputs_x2(
        |c| {
            c.replace("router ospf CORE","interface Loopback3\n ipv4 address 203.0.113.200 255.255.255.255\n!\nrouter ospf CORE")
        },
        |r| r,
    ));
    assert_eq!(computed(&without, "x1", "203.0.113.200/32"), None);
}

#[test]
fn the_ospf_cost_of_an_interface_with_no_cost_line_comes_from_the_collected_bandwidth() {
    let no_cost = |c: String| {
        c.replace(
            "   cost 10\n   network point-to-point",
            "   network point-to-point",
        )
    };
    let unknown = |e: &Estate| {
        e.guard["x1"]
            .iter()
            .find(|r| r.prefix.to_string() == "192.0.2.2/32")
            .and_then(|r| r.computed.as_ref())
            .map(|v| v.unknown.is_some())
    };
    let e = assemble(inputs_x2(no_cost, |r| r));
    assert_eq!(unknown(&e), Some(true));
    let mut inputs = inputs_x2(no_cost, |r| r);
    for i in &mut inputs {
        if let Input::Iosxr { name, sections, .. } = i
            && name == "x2"
        {
            sections.insert(
                "interfaces".to_string(),
                (
                    concat!(
                        "Tue Nov 17 10:00:01.000 UTC\n",
                        "TenGigE0/0/0/0 is up, line protocol is up\n",
                        "  Interface state transitions: 1\n",
                        "  Hardware is TenGigE, address is 0000.5e00.5302\n",
                        "  Internet address is 198.51.100.6/30\n",
                        "  MTU 1514 bytes, BW 10000000 Kbit (Max: 10000000 Kbit)\n",
                        "  Encapsulation ARPA,\n",
                        "  Full-duplex, 10000Mb/s\n",
                    )
                    .as_bytes()
                    .to_vec(),
                    "x2/interfaces".to_string(),
                ),
            );
        }
    }
    for (bandwidth, from_x2) in [(10000000, 2), (10000, 11)] {
        let mut measured = inputs.clone();
        let Input::Iosxr { sections, .. } = &mut measured[2] else {
            unreachable!()
        };
        let raw = &mut sections.get_mut("interfaces").unwrap().0;
        *raw = String::from_utf8(raw.clone())
            .unwrap()
            .replace("BW 10000000", &format!("BW {bandwidth}"))
            .into_bytes();
        let e = assemble(measured);
        assert_eq!(unknown(&e), Some(false));
        let igp = &e.bgp_routing.as_ref().unwrap().igp;
        for (router, dst, cost) in [
            ("x1", "192.0.2.2", 11),
            ("x2", "192.0.2.1", from_x2),
            ("x3", "192.0.2.2", 21),
        ] {
            let table = &igp[&(router.into(), "default".into())];
            assert_eq!(
                table.resolve(ip(dst)),
                rsim_routing::bgp::Resolution::Resolved { cost },
                "{router} {dst}"
            );
        }
    }
}

/// The BGP routes of the twin with their devices.
const BGP_ROUTES: &[(&str, &str)] = &[
    ("n1", "192.0.2.64/27"),
    ("x1", "192.0.2.64/27"),
    ("x1", "198.51.100.128/25"),
    ("x1", "203.0.113.64/26"),
    ("x1", "203.0.113.128/26"),
    ("x2", "198.51.100.128/25"),
    ("x2", "203.0.113.64/26"),
    ("x3", "192.0.2.64/27"),
    ("x3", "198.51.100.128/25"),
    ("x3", "203.0.113.64/26"),
    ("x3", "203.0.113.128/26"),
];

#[test]
fn the_ebgp_pair_the_loopback_sessions_and_the_reflector_explain_each_bgp_route() {
    crate::cases::check!(
        the_ebgp_pair_the_loopback_sessions_and_the_reflector_explain_each_bgp_route_case,
        a_route_from_a_peer_outside_the_twin_is_a_seed,
    );
}

fn the_ebgp_pair_the_loopback_sessions_and_the_reflector_explain_each_bgp_route_case() {
    let e = assemble(inputs());
    for (d, p) in BGP_ROUTES {
        let r = row(&e, d, p);
        assert_eq!(
            r.0,
            Category::Match,
            "{d} {p}: {r:?}\n{:#?}",
            e.notes.get("estate")
        );
    }
    // x3 reaches the route of the client x2 through the reflector, with the
    // next hop of x2 over OSPF.
    assert_eq!(
        row(&e, "x3", "192.0.2.64/27").2,
        ["198.51.100.9@TenGigE0/0/0/0"]
    );
    let b = e.bgp_routing.as_ref().expect("a BGP calculation");
    assert_eq!(b.input.sessions.len(), 3);
    assert!(b.gaps.is_empty(), "{:?}", b.gaps);
    for list in e.unread.values() {
        assert_eq!(list, &Vec::<String>::new());
    }
}

fn a_route_from_a_peer_outside_the_twin_is_a_seed() {
    let e = assemble(inputs());
    assert_eq!(row(&e, "n1", "198.51.100.128/25").0, Category::Seeded);
    let b = e.bgp_routing.as_ref().unwrap();
    assert_eq!(b.input.seeds.len(), 1);
    let s = &b.input.seeds[0];
    assert_eq!(s.neighbor, "203.0.113.2".parse::<IpAddr>().unwrap());
    assert!(!s.path.attributes_collected && !s.path.as_path_known);
    // No table holds the AS path, and the collected route of x1 through n1
    // passes the loop check of x1. The seed reaches x2 through x1, with the
    // next hop of x1.
    assert_eq!(
        row(&e, "x2", "198.51.100.128/25").2,
        ["198.51.100.5@TenGigE0/0/0/0"]
    );
}

#[test]
fn a_seed_of_a_collected_route_takes_the_as_path_of_a_partial_accepted_table() {
    // A row with no prefix makes each table of n1 partial, so no table is a
    // source of seeds.
    let tables = n1_section(|v| {
        for d in ["received-routes", "routes"] {
            v["default"]["203.0.113.2"][d]["answer"]["TABLE_vrf"]["ROW_vrf"][0]["TABLE_afi"]
                ["ROW_afi"][0]["TABLE_safi"]["ROW_safi"][0]["TABLE_prefix"]["ROW_prefix"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "ipprefix": "not a prefix",
                    "TABLE_path": {"ROW_path": [{"aspath": "64499", "origin": "i"}]}
                }));
        }
    });
    let e = assemble_with(inputs(), &tables);
    let seeds = &e.bgp_routing.as_ref().unwrap().input.seeds;
    assert_eq!(seeds.len(), 1, "{seeds:?}");
    let s = &seeds[0];
    assert!(!s.received && !s.path.attributes_collected && s.path.as_path_known);
    assert_eq!(
        s.path.as_path,
        rsim_routing::bgp::AsPath::sequence(&[64499])
    );
    // The seed reaches x2 through x1, with the next hop of x1.
    assert_eq!(
        row(&e, "x2", "198.51.100.128/25").2,
        ["198.51.100.5@TenGigE0/0/0/0"]
    );
    // An injected route with no stated AS path takes the AS path of the
    // received row of its prefix.
    let text = "external-route inject n1 default 203.0.113.2 192.0.2.128/25";
    let s = scenario_of(inputs(), &tables, &[text]).expect("the scenario builds");
    let seeds = &s.bgp_routing.as_ref().unwrap().input.seeds;
    let injected = seeds
        .iter()
        .find(|s| s.key.prefix.to_string() == "192.0.2.128/25")
        .expect("the injected seed");
    assert!(injected.received && injected.path.as_path_known);
    assert_eq!(
        injected.path.as_path,
        rsim_routing::bgp::AsPath::sequence(&[64499])
    );
    let text = "external-route inject n1 default 203.0.113.2 203.0.113.192/26";
    let s = scenario_of(inputs(), &tables, &[text]).expect("the scenario builds");
    let seeds = &s.bgp_routing.as_ref().unwrap().input.seeds;
    assert!(
        seeds
            .iter()
            .any(|s| s.key.prefix.to_string() == "203.0.113.192/26" && !s.path.as_path_known)
    );
}

#[test]
fn the_received_table_of_a_peer_outside_the_twin_goes_through_the_import_policy() {
    let e = assemble_with(inputs(), &n1_tables(&[]));
    let b = e.bgp_routing.as_ref().unwrap();
    assert_eq!(b.input.seeds.len(), 2);
    for s in &b.input.seeds {
        assert!(s.received && s.path.attributes_collected, "{s:?}");
    }
    assert_eq!(row(&e, "n1", "198.51.100.128/25").0, Category::Seeded);
    assert_eq!(row(&e, "x2", "198.51.100.128/25").0, Category::Match);
    // The import policy of n1 denies 192.0.2.128/25, so no device has it.
    for rows in e.guard.values() {
        assert!(
            rows.iter()
                .all(|r| r.prefix.to_string() != "192.0.2.128/25")
        );
    }
}

/// The tables of n1 of `n1-routes.json` with the answer of each direction
/// of `empty` replaced by an empty table.
fn n1_tables(empty: &[&str]) -> BTreeMap<String, BTreeMap<String, Section>> {
    let mut v: serde_json::Value = serde_json::from_str(&fixture("n1-routes.json")).unwrap();
    for d in empty {
        v["default"]["203.0.113.2"][*d]["answer"] = serde_json::json!({});
    }
    let section = Section::Fresh(v.to_string().into_bytes(), "n1/bgp_routes".into());
    BTreeMap::from([(
        "n1".to_string(),
        BTreeMap::from([(rsim_ingest::bgp_routes::ROUTES.to_string(), section)]),
    )])
}

/// The section `bgp_routes` of x1 with the accepted table of its neighbour
/// n1: the route of the peer outside the twin and the 2 networks of n1.
fn x1_tables() -> BTreeMap<String, BTreeMap<String, Section>> {
    let row = |net: &str, path: &str| {
        format!(
            "*> {net:<19}{:<20}{:>6}{:>14} {path} i",
            "198.51.100.1", "0", "0"
        )
    };
    let text = format!(
        "NEIGHBOR: default 198.51.100.1 routes
Tue Nov 17 10:00:02.000 UTC
BGP router identifier 192.0.2.1, local AS number 64502
BGP table state: Active

Status codes: s suppressed, d damped, h history, * valid, > best
              i - internal, r RIB-failure, S stale, N Nexthop-discard
Origin codes: i - IGP, e - EGP, ? - incomplete
   Network            Next Hop            Metric LocPrf Weight Path
{}
{}
{}

Processed 3 prefixes, 3 paths
",
        row("198.51.100.128/25", "64501 64499"),
        row("203.0.113.64/26", "64501"),
        row("203.0.113.128/26", "64501"),
    );
    BTreeMap::from([(
        "x1".to_string(),
        BTreeMap::from([(
            rsim_ingest::bgp_routes::ROUTES.to_string(),
            Section::Fresh(text.into_bytes(), "x1/bgp_routes".into()),
        )]),
    )])
}

/// The session section of x2 with the session to x1 in the state Idle.
fn x2_idle() -> BTreeMap<String, BTreeMap<String, Section>> {
    let summary = "\
BGP router identifier 192.0.2.2, local AS number 64502

Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd
192.0.2.1         0 64502       0       0        0    0    0 never    Idle
";
    BTreeMap::from([(
        "x2".to_string(),
        BTreeMap::from([(
            rsim_ingest::bgp::SESSIONS.to_string(),
            Section::Fresh(summary.as_bytes().to_vec(), "x2/bgp_sessions".into()),
        )]),
    )])
}

#[test]
fn a_session_whose_collected_state_is_not_established_sends_no_route() {
    let sessions = x2_idle();
    let up = assemble(inputs());
    assert_eq!(row(&up, "n1", "192.0.2.64/27").0, Category::Match);
    let e = assemble_with(inputs(), &sessions);
    let b = e.bgp_routing.as_ref().unwrap();
    let shut = |d: &str, n: &str| {
        b.input
            .processes
            .iter()
            .find(|p| p.device == d)
            .unwrap()
            .neighbors[&n.parse::<IpAddr>().unwrap()]
            .shutdown
    };
    assert!(shut("x1", "192.0.2.2") && shut("x2", "192.0.2.1"));
    assert!(
        b.notes["x2"].contains(
            &"bgp neighbor 192.0.2.1: the collected session state is Idle, and the session sends no route"
                .to_string()
        ),
        "{:?}",
        b.notes
    );
    // The route of x2 no longer reaches n1 over x1.
    assert_ne!(row(&e, "n1", "192.0.2.64/27").0, Category::Match);
    assert!(!installed(&e, "n1").contains(&"192.0.2.64/27".into()));
    assert!(row(&e, "n1", "192.0.2.64/27").2.is_empty());
}

#[test]
fn a_table_that_lacks_a_collected_route_of_its_peer_is_not_a_source_of_seeds() {
    // An empty received table, as of a neighbour with no soft
    // reconfiguration, leaves the accepted table as the source.
    let e = assemble_with(inputs(), &n1_tables(&["received-routes"]));
    let seeds = &e.bgp_routing.as_ref().unwrap().input.seeds;
    assert_eq!(seeds.len(), 1, "{seeds:?}");
    assert!(!seeds[0].received && seeds[0].path.attributes_collected);
    assert_eq!(row(&e, "n1", "198.51.100.128/25").0, Category::Seeded);
    // With both tables empty, the collected route is the seed.
    let e = assemble_with(inputs(), &n1_tables(&["received-routes", "routes"]));
    let seeds = &e.bgp_routing.as_ref().unwrap().input.seeds;
    assert_eq!(seeds.len(), 1, "{seeds:?}");
    assert!(!seeds[0].received && !seeds[0].path.attributes_collected);
    assert_eq!(row(&e, "n1", "198.51.100.128/25").0, Category::Seeded);
}

#[test]
fn the_import_policy_of_x1_selects_the_path_of_n1_by_the_local_preference() {
    let e = assemble(inputs());
    assert_eq!(
        row(&e, "x1", "203.0.113.128/26").2,
        ["198.51.100.1@TenGigE0/0/0/0"]
    );
    // With no local preference, the shorter AS path of x2 wins, and the
    // computed route differs from the collected route.
    let x1 = fixture("x1-config.txt").replace("    set local-preference 200\n", "");
    let e = assemble(inputs_with(&fixture("n1-config.txt"), &x1));
    let r = row(&e, "x1", "203.0.113.128/26");
    assert_eq!(r.0, Category::Differ, "{r:?}");
    assert_eq!(r.2, ["198.51.100.6@TenGigE0/0/0/1"]);
}

#[test]
fn ospf_reaches_a_loopback_also_advertised_over_connected_ibgp() {
    use rsim_routing::bgp::Resolution;
    let x1 = fixture("x1-config.txt").replace(
        "neighbor 192.0.2.2\n  remote-as 64502\n  description x2\n  update-source Loopback0",
        "neighbor 198.51.100.6\n  remote-as 64502\n  description x2",
    );
    let x2 = fixture("x2-config.txt")
        .replace("router bgp 64502", "route-policy VIA-LOOPBACK\n  if destination in (192.0.2.64/27) then\n    set next-hop 192.0.2.2\n  endif\n  pass\nend-policy\n!\nrouter bgp 64502")
        .replace("  network 192.0.2.64/27", "  network 192.0.2.2/32\n  network 192.0.2.64/27")
        .replace("neighbor 192.0.2.1", "neighbor 198.51.100.5")
        .replace("  update-source Loopback0\n  address-family ipv4 unicast", "  address-family ipv4 unicast\n   route-policy VIA-LOOPBACK out");
    let mut devices = inputs_with(&fixture("n1-config.txt"), &x1);
    for device in &mut devices {
        if let Input::Iosxr { name, config, .. } = device
            && name == "x2"
        {
            *config = x2.clone().into_bytes();
        }
    }
    let e = assemble(devices);
    let b = e.bgp_routing.as_ref().unwrap();
    let node = pair("x1", "default");
    let loopback = ip("192.0.2.2");
    let view = &b.igp[&node];
    assert_eq!(
        view.lookup(loopback).unwrap().1.kind,
        RouteKind::Learned(RouteProtocol::Ospf)
    );
    assert_eq!(view.resolve(loopback), Resolution::Resolved { cost: 11 });
    let prefix: rsim_core::Prefix = "192.0.2.64/27".parse().unwrap();
    assert_eq!(
        b.installed[&node].next_hops.get(&prefix),
        Some(&BTreeSet::from([loopback])),
        "{:?}",
        b.gaps
    );
}

#[test]
fn a_prefix_that_bgp_installs_in_the_round_before_is_a_bgp_prefix_of_the_igp_view() {
    // n1 redistributes its connected 203.0.113.0/30 to x1 over eBGP. x1 has
    // a floating static route of it and no collected BGP route of it.
    let n1 = fixture("n1-config.txt")
        .replace(
            "    network 203.0.113.128/26\n",
            "    network 203.0.113.128/26\n    redistribute direct route-map ALL\n",
        )
        .replace(
            "route-map FROM-ISP permit 10\n",
            "route-map ALL permit 10\nroute-map FROM-ISP permit 10\n",
        );
    let x1 = format!(
        "{}router static\n address-family ipv4 unicast\n  203.0.113.0/30 198.51.100.1 250\n !\n!\n",
        fixture("x1-config.txt")
    );
    let e = assemble(inputs_with(&n1, &x1));
    let b = e.bgp_routing.as_ref().unwrap();
    let prefix = "203.0.113.0/30".parse().unwrap();
    let x1_view = &b.igp[&pair("x1", "default")];
    assert_eq!(
        x1_view.bgp_hops[&prefix],
        (BTreeSet::from([ip("198.51.100.1")]), 0)
    );
    for view in [x1_view, &b.igp[&pair("n1", "default")]] {
        assert_eq!(
            view.resolve(ip("203.0.113.2")),
            rsim_routing::bgp::Resolution::Resolved { cost: 0 }
        );
    }
    let down = scenario_of(
        inputs_with(&n1, &x1),
        &BTreeMap::new(),
        &["session-down bgp x1 default 198.51.100.1"],
    )
    .unwrap();
    let fallback = &down.bgp_routing.as_ref().unwrap().igp[&pair("x1", "default")];
    assert!(!fallback.bgp_hops.contains_key(&prefix));
    assert_eq!(
        fallback.lookup(ip("203.0.113.2")).unwrap().1.kind,
        RouteKind::Static
    );
}

/// The inputs where n1 redistributes a static route of 192.0.2.2/32, the
/// loopback of x2 that x1 has from OSPF, to x1 over eBGP. No collected BGP
/// route of x1 holds the prefix.
fn loopback_inputs() -> Vec<Input> {
    let n1 = fixture("n1-config.txt")
        .replace(
            "ip route 203.0.113.128/26 Null0\n",
            "ip route 203.0.113.128/26 Null0\nip route 192.0.2.2/32 Null0\n",
        )
        .replace(
            "    network 203.0.113.128/26\n",
            "    network 203.0.113.128/26\n    redistribute static route-map ALL\n",
        )
        .replace(
            "route-map FROM-ISP permit 10\n",
            "route-map ALL permit 10\nroute-map FROM-ISP permit 10\n",
        );
    inputs_with(&n1, &fixture("x1-config.txt"))
}

/// The count of rounds of the note "routing rounds: N rounds" of `e`.
fn converged_rounds(e: &Estate) -> Option<usize> {
    e.notes.get("estate")?.iter().find_map(|n| {
        n.strip_prefix("routing rounds: ")?
            .strip_suffix(" rounds")?
            .parse()
            .ok()
    })
}

#[test]
fn a_redistributed_ebgp_route_of_an_ospf_loopback_enters_the_igp_view_in_round_2_and_the_rounds_converge()
 {
    let x1 = ("x1".to_string(), "default".to_string());
    let p: rsim_core::Prefix = "192.0.2.2/32".parse().unwrap();
    let loopback = ip("192.0.2.2");
    // The IGP view of the first calculation holds no BGP route of the
    // loopback.
    let none = BTreeMap::new();
    let twin = assemble(loopback_inputs())
        .builder
        .build()
        .expect("the twin builds");
    let base = estate::assemble_base(loopback_inputs(), &none, &twin).unwrap();
    let first = &base.bgp_reads().first().expect("a first calculation").igp[&x1];
    let (found, route) = first.lookup(loopback).expect("a route of the loopback");
    assert_eq!(
        (found, route.kind),
        (p, RouteKind::Learned(RouteProtocol::Ospf))
    );
    // The eBGP winner reaches the loopback over the directly connected peer.
    let e = assemble(loopback_inputs());
    let b = e.bgp_routing.as_ref().unwrap();
    let held = b.installed.get(&x1).expect("the BGP routes of x1");
    assert!(held.routes.contains_key(&p), "{held:?}");
    assert_eq!(
        b.igp[&x1].bgp_hops[&p],
        (BTreeSet::from([ip("198.51.100.1")]), 0)
    );
    assert_eq!(
        b.igp[&x1].resolve(loopback),
        rsim_routing::bgp::Resolution::Resolved { cost: 0 }
    );
    let down = scenario_of(
        loopback_inputs(),
        &none,
        &["session-down bgp x1 default 198.51.100.1"],
    )
    .unwrap();
    let fallback = &down.bgp_routing.as_ref().unwrap().igp[&x1];
    assert!(!fallback.bgp_hops.contains_key(&p));
    assert_eq!(
        fallback.lookup(loopback).unwrap().1.kind,
        RouteKind::Learned(RouteProtocol::Ospf)
    );
    assert_eq!(
        fallback.resolve(loopback),
        rsim_routing::bgp::Resolution::Resolved { cost: 11 }
    );
    let rounds = converged_rounds(&e).unwrap_or_else(|| panic!("{:?}", e.notes.get("estate")));
    assert!(rounds >= 2, "{rounds}");
}

#[test]
fn a_mutual_redistribution_of_bgp_and_ospf_that_withdraws_its_own_source_is_a_cycle_of_the_rounds()
{
    // x1 redistributes its eBGP routes into OSPF, and x2 redistributes its
    // external OSPF routes into BGP. The local path of x2 has an empty AS
    // path, so x1 prefers it over the eBGP path of n1 for 203.0.113.64/26
    // and stops its redistribution, which withdraws the OSPF route of x2.
    let x1 = fixture("x1-config.txt").replace(
        " area 0\n  interface Loopback0\n",
        " redistribute bgp 64502\n area 0\n  interface Loopback0\n",
    );
    let mut inputs = inputs_with(&fixture("n1-config.txt"), &x1);
    for i in &mut inputs {
        if let Input::Iosxr { name, config, .. } = i
            && name == "x2"
        {
            let text = String::from_utf8(config.clone()).unwrap().replace(
                "  network 203.0.113.128/26\n",
                "  network 203.0.113.128/26\n  redistribute ospf CORE match external\n",
            );
            *config = text.into_bytes();
        }
    }
    let e = assemble(inputs);
    let notes = e.notes.get("estate").cloned().unwrap_or_default();
    let why = notes
        .iter()
        .find(|n| n.starts_with("routing rounds: a cycle of"))
        .unwrap_or_else(|| panic!("{notes:?}"));
    let p: rsim_core::Prefix = "203.0.113.64/26".parse().unwrap();
    let computed = e.guard["x1"]
        .iter()
        .find(|r| r.vrf == "default" && r.prefix == p)
        .and_then(|r| r.computed.clone())
        .unwrap_or_else(|| panic!("{:#?}", e.guard["x1"]));
    assert_eq!(computed.unknown.as_deref(), Some(why.as_str()));
    assert!(computed.next_hops.is_empty(), "{computed:?}");
}

#[test]
fn a_redistribution_that_is_not_lowered_on_n1_makes_each_bgp_route_of_its_component_not_computed() {
    let n1 = fixture("n1-config.txt").replace(
        "    network 203.0.113.128/26\n",
        "    network 203.0.113.128/26\n    redistribute eigrp 1 route-map FROM-ISP\n",
    );
    let e = assemble(inputs_with(&n1, &fixture("x1-config.txt")));
    for (d, p) in BGP_ROUTES {
        let r = row(&e, d, p);
        assert_eq!(r.0, Category::NotComputed, "{d} {p}: {r:?}");
        assert_eq!(
            r.1, "bgp gap: redistribute eigrp 1 route-map FROM-ISP on n1",
            "{d} {p}"
        );
    }
    // A gap covers the route of the peer outside the twin too.
    assert_eq!(
        row(&e, "n1", "198.51.100.128/25"),
        (
            Category::NotComputed,
            "bgp gap: redistribute eigrp 1 route-map FROM-ISP on n1".to_string(),
            Vec::<String>::new()
        )
    );
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The scenario of the inputs with the layers of `texts`.
fn scenario_of(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, BTreeMap<String, Section>>,
    texts: &[&str],
) -> Result<Estate, String> {
    let layers: Vec<Layer> = texts.iter().map(|t| Layer::parse(t).unwrap()).collect();
    assemble_scenario(inputs, sessions, &BTreeMap::new(), &layers)
}

fn scenario(texts: &[&str]) -> Estate {
    scenario_of(inputs(), &BTreeMap::new(), texts).expect("the scenario builds")
}

fn route_query(e: Estate, device: &str, ingress: &str, dst: &str) -> Answer {
    let t = e.builder.build().expect("the twin builds");
    let h = Header::request(ip("198.51.100.200"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22);
    let q = Query::path(&t, &h)
        .with_ingress(device, ingress)
        .without_reply();
    Executor::new(&t).run(&q).expect("the query runs")
}

/// The reason and the files of the provenance of the route lookup step of
/// `device` for a packet to `dst` that enters on `ingress`.
fn lookup(e: Estate, device: &str, ingress: &str, dst: &str) -> (String, Vec<String>) {
    let a = route_query(e, device, ingress, dst);
    let name = format!("{device}/route");
    let mut lookups = a.branches().map(|branch| {
        let step = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == name)
            .unwrap_or_else(|| panic!("no route lookup of {device} in {branch:?}"));
        (
            step.reason.detail.clone(),
            step.provenance
                .iter()
                .map(|p| p.file.to_string())
                .collect::<Vec<_>>(),
        )
    });
    let first = lookups.next().expect("at least one forwarding decision");
    for other in lookups {
        assert_eq!(other, first, "{device} {dst}");
    }
    first
}

/// The BGP sessions of the calculation, each as its 2 devices.
fn sessions(e: &Estate) -> Vec<(String, String)> {
    let b = e.bgp_routing.as_ref().expect("a BGP calculation");
    b.input
        .sessions
        .iter()
        .map(|s| (s.a.device.clone(), s.b.device.clone()))
        .collect()
}

/// The prefixes of the BGP routes that the route table of the default VRF
/// of `device` installs.
fn installed(e: &Estate, device: &str) -> Vec<String> {
    let b = e.bgp_routing.as_ref().expect("a BGP calculation");
    b.installed
        .get(&(device.to_string(), "default".to_string()))
        .map(|i| i.routes.keys().map(|p| p.to_string()).collect())
        .unwrap_or_default()
}

fn pair(a: &str, b: &str) -> (String, String) {
    (a.to_string(), b.to_string())
}

#[test]
fn a_link_down_on_the_interface_of_a_network_statement_withdraws_the_network() {
    let base = assemble(inputs());
    assert_eq!(row(&base, "x3", "203.0.113.64/26").0, Category::Match);
    let kept = lookup(assemble(inputs()), "x3", "TenGigE0/0/0/0", "192.0.2.70");
    // The LAN port of n1 has no link and ends no session.
    let s = scenario(&["link-down n1:Ethernet1/3"]);
    assert_eq!(s.guard, base.guard);
    assert_eq!(sessions(&s).len(), 3);
    assert_eq!(sessions(&s), sessions(&base));
    assert!(
        kept.0.contains("192.0.2.64/27") && kept.0.contains("via 198.51.100.9 on TenGigE0/0/0/0"),
        "{kept:?}"
    );
    assert!(!installed(&s, "x3").contains(&"203.0.113.64/26".to_string()));
    let (detail, _) = lookup(s, "x3", "TenGigE0/0/0/0", "203.0.113.70");
    assert!(detail.contains("no route"), "{detail}");
    // A BGP route that does not change keeps its collected route.
    let s = scenario(&["link-down n1:Ethernet1/3"]);
    assert_eq!(lookup(s, "x3", "TenGigE0/0/0/0", "192.0.2.70"), kept);
}

#[test]
fn a_link_down_on_the_link_of_an_ebgp_session_takes_the_session_down_and_bgp_is_computed_again() {
    let s = scenario(&["link-down n1:Ethernet1/1"]);
    assert_eq!(sessions(&s), [pair("x1", "x2"), pair("x1", "x3")]);
    // x3 has no route of the networks of n1, and n1 none of the network of
    // x2. x3 keeps the route of x2.
    assert_eq!(installed(&s, "x3"), ["192.0.2.64/27", "203.0.113.128/26"]);
    assert_eq!(installed(&s, "n1"), ["198.51.100.128/25"]);
    let layer = "layer 1: link-down n1:Ethernet1/1".to_string();
    let (detail, files) = lookup(s, "x3", "TenGigE0/0/0/0", "203.0.113.70");
    assert!(detail.contains("no route"), "{detail}");
    assert!(!files.contains(&layer), "{files:?}");
    // At x1, the anycast network 203.0.113.128/26 goes to x2 in place of
    // n1. x3 keeps its collected route through x1.
    let s = scenario(&["link-down n1:Ethernet1/1"]);
    let (detail, files) = lookup(s, "x1", "TenGigE0/0/0/2", "203.0.113.130");
    assert!(detail.contains("198.51.100.6"), "{detail}");
    assert!(files.contains(&layer), "{files:?}");
    let base = lookup(assemble(inputs()), "x3", "TenGigE0/0/0/0", "203.0.113.130");
    let s = scenario(&["link-down n1:Ethernet1/1"]);
    assert_eq!(lookup(s, "x3", "TenGigE0/0/0/0", "203.0.113.130"), base);
}

#[test]
fn a_link_down_that_removes_the_ospf_route_of_a_peer_takes_the_ibgp_session_down() {
    // The loopback of x2 has no route at x1 with the link of x1 to x2 down.
    let s = scenario(&["link-down x1:TenGigE0/0/0/1"]);
    assert_eq!(sessions(&s), [pair("n1", "x1"), pair("x1", "x3")]);
    let b = s.bgp_routing.as_ref().unwrap();
    assert!(b.gaps.is_empty(), "{:?}", b.gaps);
    for d in ["n1", "x1", "x3"] {
        assert!(
            !installed(&s, d).contains(&"192.0.2.64/27".to_string()),
            "{d}"
        );
    }
    // The anycast network of x2 and n1 goes to n1 only.
    let (detail, _) = lookup(s, "x3", "TenGigE0/0/0/0", "192.0.2.70");
    assert!(detail.contains("no route"), "{detail}");
}

#[test]
fn a_session_down_layer_takes_down_both_ends_and_bgp_is_computed_again() {
    let s = scenario(&["session-down bgp x1 default 192.0.2.2"]);
    let b = s.bgp_routing.as_ref().unwrap();
    assert!(b.gaps.is_empty(), "{:?}", b.gaps);
    for (d, a) in [("x1", "192.0.2.2"), ("x2", "192.0.2.1")] {
        let p = b.input.processes.iter().find(|p| p.device == d).unwrap();
        assert!(p.neighbors[&ip(a)].shutdown, "{d} {a}");
    }
    // The network 192.0.2.64/27 of x2 is at no other device, and x2 has no
    // route of the other devices.
    assert_eq!(installed(&s, "x2"), Vec::<String>::new());
    for d in ["n1", "x1", "x3"] {
        assert!(
            !installed(&s, d).contains(&"192.0.2.64/27".to_string()),
            "{d}"
        );
    }
    let (detail, _) = lookup(s, "x3", "TenGigE0/0/0/0", "192.0.2.70");
    assert!(detail.contains("no route"), "{detail}");
    // The same layer from the other end gives the same sessions.
    let other = scenario(&["session-down bgp x2 default 192.0.2.1"]);
    let s = scenario(&["session-down bgp x1 default 192.0.2.2"]);
    assert_eq!(
        other.bgp_routing.unwrap().input.processes,
        s.bgp_routing.unwrap().input.processes
    );
}

#[test]
fn a_session_up_layer_brings_up_a_session_that_the_config_shuts_down() {
    let x1 =
        fixture("x1-config.txt").replace("  description x3\n", "  description x3\n  shutdown\n");
    let inputs = || inputs_with(&fixture("n1-config.txt"), &x1);
    let base = assemble_with(inputs(), &x1_tables());
    assert_eq!(installed(&base, "x3"), Vec::<String>::new());
    let s = scenario_of(
        inputs(),
        &x1_tables(),
        &["session-up bgp x3 default 192.0.2.1"],
    )
    .expect("the scenario builds");
    assert_eq!(
        installed(&s, "x3"),
        installed(&assemble_with(self::inputs(), &x1_tables()), "x3")
    );
    assert_eq!(
        installed(&s, "x3"),
        [
            "192.0.2.64/27",
            "198.51.100.128/25",
            "203.0.113.64/26",
            "203.0.113.128/26"
        ]
    );
    // The collected table of x3 has the routes that the base does not
    // compute, so the guard of the base does not match.
    let (detail, _) = lookup(s, "x3", "TenGigE0/0/0/0", "203.0.113.70");
    assert!(detail.contains(GUARD_MISMATCH), "{detail}");
    let err = scenario_of(
        self::inputs(),
        &BTreeMap::new(),
        &["session-up bgp x3 default 192.0.2.1"],
    )
    .err()
    .expect("the layer is refused");
    assert_eq!(
        err,
        "session-up bgp x3 default 192.0.2.1: the session is not shut down"
    );
}

#[test]
fn a_session_down_layer_to_a_peer_outside_the_twin_removes_its_routes() {
    let s = scenario(&["session-down bgp n1 default 203.0.113.2"]);
    let b = s.bgp_routing.as_ref().unwrap();
    assert!(b.input.seeds.is_empty(), "{:?}", b.input.seeds);
    assert!(b.gaps.is_empty(), "{:?}", b.gaps);
    for d in ["n1", "x1", "x2", "x3"] {
        assert!(
            !installed(&s, d).contains(&"198.51.100.128/25".to_string()),
            "{d}"
        );
    }
    let (detail, _) = lookup(s, "x3", "TenGigE0/0/0/0", "198.51.100.130");
    assert!(detail.contains("no route"), "{detail}");
}

#[test]
fn a_session_up_layer_to_a_peer_outside_the_twin_is_a_gap() {
    // The routes of a peer that is shut down in the base are not collected.
    let peer = "    remote-as 64499\n";
    let n1 = fixture("n1-config.txt");
    assert!(n1.contains(peer));
    let n1 = n1.replace(peer, &format!("{peer}    shutdown\n"));
    let s = scenario_of(
        inputs_with(&n1, &fixture("x1-config.txt")),
        &BTreeMap::new(),
        &["session-up bgp n1 default 203.0.113.2"],
    )
    .expect("the scenario builds");
    let b = s.bgp_routing.as_ref().unwrap();
    assert_eq!(
        b.gaps["n1"],
        [
            "bgp gap: neighbor 203.0.113.2: the peer was inactive, future advertisements are unknown on n1"
        ]
    );
    let (detail, _) = lookup(s, "x3", "TenGigE0/0/0/0", "203.0.113.70");
    assert!(
        detail.contains("the peer was inactive, future advertisements are unknown"),
        "{detail}"
    );
}

#[test]
fn a_drain_device_layer_sets_graceful_shutdown_on_each_bgp_session_and_keeps_sessions_up() {
    let s = scenario(&["drain-device x2"]);
    let b = s.bgp_routing.as_ref().unwrap();
    assert!(b.gaps.is_empty(), "{:?}", b.gaps);
    let process = |d: &str| b.input.processes.iter().find(|p| p.device == d).unwrap();
    let x2 = process("x2");
    assert!(!x2.neighbors.is_empty());
    assert!(
        x2.neighbors
            .values()
            .all(|n| !n.shutdown && n.graceful_shutdown)
    );
    assert!(!process("x1").neighbors[&ip("192.0.2.2")].shutdown);
    assert!(!process("x1").neighbors[&ip("192.0.2.3")].graceful_shutdown);
    // The path of 192.0.2.64/27 that x2 in graceful maintenance sends to x1
    // is not known on IOS-XR.
    let res = b.result.as_deref().unwrap().as_ref().unwrap();
    let key = rsim_routing::bgp::RouteKey::unicast("192.0.2.64/27".parse().unwrap());
    let state = res.routes.route("x1", "default", &key).unwrap();
    let rsim_routing::bgp::RouteState::Unknown(u) = &*state else {
        panic!("{state:?}");
    };
    let text = rsim_routing::bgp::Reason::VendorRuleNotKnown.text();
    assert!(
        u.reason == rsim_routing::bgp::Reason::VendorRuleNotKnown
            || u.details.iter().any(|d| d.starts_with(text)),
        "{u}"
    );
    // The drain of x1 sets graceful shutdown on its 3 sessions, also the session to n1.
    let s = scenario(&["drain-device x1"]);
    let b = s.bgp_routing.as_ref().unwrap();
    let x1 = b.input.processes.iter().find(|p| p.device == "x1").unwrap();
    assert_eq!(x1.neighbors.len(), 3);
    assert!(
        x1.neighbors
            .values()
            .all(|n| !n.shutdown && n.graceful_shutdown)
    );
    // The macro reads the sessions of the base, so a scenario with a
    // session-up layer has no drain.
    let shut =
        fixture("x1-config.txt").replace("  description x3\n", "  description x3\n  shutdown\n");
    let err = scenario_of(
        inputs_with(&fixture("n1-config.txt"), &shut),
        &BTreeMap::new(),
        &["session-up bgp x3 default 192.0.2.1", "drain-device x1"],
    )
    .err()
    .expect("the macro is refused");
    assert_eq!(err, "drain-device x1: the scenario has a session-up layer");
}

#[test]
fn a_device_down_layer_takes_down_its_links_and_its_bgp_process() {
    let s = scenario(&["device-down x2"]);
    assert_eq!(sessions(&s), [pair("n1", "x1"), pair("x1", "x3")]);
    let b = s.bgp_routing.as_ref().unwrap();
    assert!(b.gaps.is_empty(), "{:?}", b.gaps);
    assert!(b.input.processes.iter().all(|p| p.device != "x2"));
    for d in ["n1", "x1", "x3"] {
        assert!(
            !installed(&s, d).contains(&"192.0.2.64/27".to_string()),
            "{d}"
        );
    }
    let (detail, _) = lookup(s, "x3", "TenGigE0/0/0/0", "192.0.2.70");
    assert!(detail.contains("no route"), "{detail}");
}

#[test]
fn a_withdrawn_route_of_a_peer_outside_the_twin_is_at_no_device() {
    let text = "external-route withdraw n1 default 203.0.113.2 198.51.100.128/25";
    let s = scenario(&[text]);
    assert!(s.bgp_routing.as_ref().unwrap().input.seeds.is_empty());
    for d in ["n1", "x1", "x2", "x3"] {
        assert!(
            !installed(&s, d).contains(&"198.51.100.128/25".to_string()),
            "{d}"
        );
    }
    let (detail, _) = lookup(s, "n1", "Ethernet1/3", "198.51.100.130");
    assert!(detail.contains("no route"), "{detail}");
}

#[test]
fn an_injected_route_of_a_peer_outside_the_twin_goes_through_the_import_policy_to_each_device() {
    // The import policy of n1 permits only the prefixes of 198.51.100.128/25.
    let ok = "external-route inject n1 default 203.0.113.2 198.51.100.192/26 as-path 64499,64511";
    let denied = "external-route inject n1 default 203.0.113.2 203.0.113.192/26";
    let s = scenario(&[ok, denied]);
    for d in ["n1", "x1", "x2", "x3"] {
        let c = installed(&s, d);
        assert!(c.contains(&"198.51.100.192/26".to_string()), "{d}: {c:?}");
        assert!(!c.contains(&"203.0.113.192/26".to_string()), "{d}: {c:?}");
    }
    let (detail, files) = lookup(s, "x3", "TenGigE0/0/0/0", "198.51.100.200");
    assert!(!detail.contains("unknown"), "{detail}");
    assert!(files.contains(&format!("layer 1: {ok}")), "{files:?}");
}

/// Only these dual-provider tests need a /29. Keep connected, local and
/// configured routes consistent before constructing any source layer.
fn two_external_peers(config: &str) -> (String, Vec<Input>) {
    assert_eq!(config.matches("203.0.113.1/30").count(), 1);
    let config = config.replace("203.0.113.1/30", "203.0.113.1/29");
    let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    let mut rows = collected
        .routes
        .iter_mut()
        .filter(|row| row.prefix == "203.0.113.0/30");
    let wan = rows.next().unwrap();
    assert_eq!(wan.interface.as_deref(), Some("Ethernet1/2"));
    assert_eq!(wan.protocol.as_str(), "direct");
    wan.prefix = "203.0.113.0/29".into();
    assert!(rows.next().is_none());
    assert!(
        collected
            .routes
            .iter()
            .any(|r| r.prefix == "203.0.113.1/32" && r.protocol.as_str() == "local")
    );
    if config.contains("ip route 0.0.0.0/0 Null0") {
        let mut default = collected
            .routes
            .iter()
            .find(|r| r.protocol.as_str() == "static")
            .unwrap()
            .clone();
        default.prefix = "0.0.0.0/0".into();
        default.span = row_span("n1", "routes", "b1", collected.routes.len() as u64);
        collected.routes.push(default);
    }
    let base = assemble(devices.clone());
    let p = base
        .bgp_routing
        .as_ref()
        .unwrap()
        .input
        .processes
        .iter()
        .find(|p| p.device == "n1" && p.vrf == "default")
        .unwrap();
    assert_eq!(p.asn.0, 64501);
    for (peer, asn) in [("203.0.113.2", 64499), ("203.0.113.3", 64498)] {
        let neighbor = &p.neighbors[&ip(peer)];
        assert_eq!(neighbor.remote_as.0, asn);
        assert!(
            neighbor
                .activated
                .contains(&rsim_routing::bgp::Family::Ipv4Unicast)
        );
    }
    (config, devices)
}

fn wan_lookup(e: Estate, dst: &str) -> (String, Vec<String>, rsim_core::VerdictKind) {
    let t = e.builder.build().unwrap();
    let h = Header::request(ip("203.0.113.70"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("n1", "Ethernet1/3")
                .without_reply(),
        )
        .unwrap();
    assert_eq!(a.branch_count(), 1);
    assert!(a.reply_of(0).is_none());
    let b = a.branches().next().unwrap();
    let mut steps = b.steps.iter().filter(|s| s.function.as_str() == "n1/route");
    let step = steps.next().unwrap();
    assert!(steps.next().is_none());
    (
        step.reason.detail.clone(),
        step.provenance.iter().map(|p| p.file.to_string()).collect(),
        b.verdict.kind(),
    )
}

fn backup_offer(v: &serde_json::Value, prefix: &str, truncated: bool) -> serde_json::Value {
    let mut copy = v.clone();
    let rows = received_rows(&mut copy);
    rows.retain(|r| r["ipprefix"] == prefix);
    assert_eq!(rows.len(), 1);
    if truncated {
        assert!(
            rows[0]
                .as_object_mut()
                .unwrap()
                .remove("TABLE_path")
                .is_some()
        );
    } else {
        let path = &mut rows[0]["TABLE_path"]["ROW_path"][0];
        path["ipnexthop"] = "203.0.113.3".into();
        path["aspath"] = "64498 64497".into();
    }
    copy["default"]["203.0.113.2"]["received-routes"].take()
}

#[test]
fn a_decision_between_a_seed_with_no_collected_attributes_and_an_injected_route_is_unknown() {
    // A second peer outside the twin, with no collected route.
    let n1 = format!(
        "{}  neighbor 203.0.113.3\n    remote-as 64498\n    address-family ipv4 unicast\n",
        fixture("n1-config.txt")
    );
    let (_, devices) = two_external_peers(&n1);
    let inputs = || devices.clone();
    let base = assemble(inputs());
    assert_eq!(row(&base, "n1", "198.51.100.128/25").0, Category::Seeded);
    let text = "external-route inject n1 default 203.0.113.3 198.51.100.128/25 as-path 64498";
    let s = scenario_of(inputs(), &BTreeMap::new(), &[text]).expect("the scenario builds");
    let (detail, files, kind) = wan_lookup(s, "198.51.100.130");
    assert_eq!(kind, rsim_core::VerdictKind::Unknown);
    assert!(detail.contains("path attributes not collected"), "{detail}");
    assert!(files.contains(&format!("layer 1: {text}")), "{files:?}");
    // With the attributes of the received table, the decision is known.
    let s = scenario_of(inputs(), &n1_tables(&[]), &[text]).expect("the scenario builds");
    let (detail, _, _) = wan_lookup(s, "198.51.100.130");
    assert!(detail.contains("via 203.0.113.2"), "{detail}");

    // An unknown weight can outrank the injected offer or lose to it.
    let weighted = n1.replace(
        "router bgp 64501",
        "route-map BACKUP permit 10\n  set weight 50\nrouter bgp 64501",
    ) + "      route-map BACKUP in\n";
    let (_, uncertain) = two_external_peers(&weighted);
    let s = scenario_of(uncertain, &BTreeMap::new(), &[text]).unwrap();
    let (why, _, kind) = wan_lookup(s, "198.51.100.130");
    assert_eq!(kind, rsim_core::VerdictKind::Unknown);
    assert!(why.contains("path attributes not collected"), "{why}");
    for (weight, winner) in [(0, "203.0.113.3"), (100, "203.0.113.2")] {
        // Weight is local to n1, so apply it on receipt rather than
        // transmitting it as an eBGP path attribute.
        let cfg = weighted.replace(
            "  set local-preference 150",
            &format!("  set local-preference 150\n  set weight {weight}"),
        );
        let (_, weighted) = two_external_peers(&cfg);
        let tables = n1_tables(&[]);
        let (before, _, _) = wan_lookup(assemble_with(weighted.clone(), &tables), "198.51.100.130");
        assert!(before.contains("via 203.0.113.2"), "{before}");
        let e = scenario_of(weighted.clone(), &tables, &[text]).unwrap();
        let (after, _, _) = wan_lookup(e, "198.51.100.130");
        assert!(after.contains(&format!("via {winner}")), "{weight} {after}");
    }
}

#[test]
fn a_changed_route_of_a_peer_outside_the_twin_gets_the_stated_attributes() {
    let text = "external-route modify n1 default 203.0.113.2 198.51.100.128/25 med 50";
    // The path of the received table goes through the import policy.
    let s = scenario_of(inputs(), &n1_tables(&[]), &[text]).expect("the scenario builds");
    let b = s.bgp_routing.as_ref().unwrap();
    let seed = |b: &rsim_ingest::bgp_build::BgpBuild| {
        b.input
            .seeds
            .iter()
            .find(|s| s.key.prefix.to_string() == "198.51.100.128/25")
            .cloned()
            .unwrap()
    };
    assert_eq!(seed(b).path.med, Some(50));
    assert!(seed(b).received);
    assert!(b.gaps.is_empty(), "{:?}", b.gaps);
    // The path of the collected route is the path after the import policy
    // of n1, so the changed path is a gap.
    let s = scenario(&[text]);
    let b = s.bgp_routing.as_ref().unwrap();
    assert_eq!(
        b.gaps["n1"],
        ["bgp gap: neighbor 203.0.113.2: received table not collected on n1"]
    );
    let (detail, _) = lookup(s, "x3", "TenGigE0/0/0/0", "203.0.113.70");
    assert!(detail.contains("received table not collected"), "{detail}");
}

#[test]
fn a_layer_that_names_no_session_or_no_route_is_refused() {
    let err = |text: &str| {
        scenario_of(inputs(), &BTreeMap::new(), &[text])
            .err()
            .unwrap_or_else(|| panic!("{text} is not refused"))
    };
    assert_eq!(
        err("session-down bgp x1 default 192.0.2.9"),
        "session-down bgp x1 default 192.0.2.9: no neighbor 192.0.2.9 in the vrf default of x1"
    );
    assert_eq!(
        err("session-down bgp x1 RED 192.0.2.2"),
        "session-down bgp x1 RED 192.0.2.2: no bgp process of the vrf RED on x1"
    );
    assert_eq!(
        err("session-down bgp x9 default 192.0.2.2"),
        "session-down bgp x9 default 192.0.2.2: no device x9 in the twin"
    );
    let at_x1 = "external-route withdraw n1 default 198.51.100.2 192.0.2.64/27";
    assert_eq!(
        err(at_x1),
        format!(
            "{at_x1}: 198.51.100.2 is not a neighbor outside the twin in the vrf default of n1"
        )
    );
    let held = "external-route inject n1 default 203.0.113.2 198.51.100.128/25";
    assert_eq!(
        err(held),
        format!("{held}: the neighbor sends the route in the base")
    );
    let none = "external-route withdraw n1 default 203.0.113.2 203.0.113.192/26";
    assert_eq!(
        err(none),
        format!("{none}: the neighbor sends no such route in the base")
    );
}

#[test]
fn removing_the_only_other_origin_proves_the_observed_ebgp_exit() {
    // At x1 the shorter AS path from x2 wins in the computed base.
    // The RIB uses n1. After removing x2 the sole source is n1's
    // locally originated static discard. Its ISP only supplies a /25
    // outside this prefix and x3 has no independent way to originate it.
    let x1 = fixture("x1-config.txt").replace("    set local-preference 200\n", "");
    let inputs = || inputs_with(&fixture("n1-config.txt"), &x1);
    let prefix = "203.0.113.128/26";
    let base = assemble(inputs());
    let original = row(&base, "x1", prefix);
    assert_eq!(original.0, Category::Differ);
    assert_eq!(original.2, ["198.51.100.6@TenGigE0/0/0/1"]);
    assert_eq!(row(&base, "n1", prefix).0, Category::Match);
    let query = |e| lookup(e, "x1", "TenGigE0/0/0/2", "203.0.113.130");
    let before = query(base);
    assert!(before.0.contains("198.51.100.1"), "{before:?}");

    let change = |text| scenario_of(inputs(), &BTreeMap::new(), &[text]).unwrap();
    for edit in [
        "session-down bgp x1 default 192.0.2.2",
        "session-down bgp x2 default 192.0.2.1",
    ] {
        let s = change(edit);
        assert_eq!(row(&s, "x1", prefix), original);
        assert!(!installed(&s, "x1").contains(&"192.0.2.64/27".to_owned()));
        let (detail, files) = query(s);
        assert_eq!(detail, before.0);
        assert!(files.iter().any(|f| f == "x1/rib"), "{files:?}");
        assert!(files.iter().any(|f| f == "n1/config"), "{files:?}");
        assert!(
            files.iter().any(|f| f.starts_with("n1/routes@b1")),
            "{files:?}"
        );
        assert!(files.contains(&format!("layer 1: {edit}")), "{files:?}");
    }
    // Shutting the non-originating client leaves both explanations.
    let (detail, _) = query(change("session-down bgp x1 default 192.0.2.3"));
    assert!(detail.contains(GUARD_MISMATCH), "{detail}");
    assert_eq!(query(assemble(inputs())), before);
}

#[test]
fn the_surviving_direct_origin_discards_the_packet_without_a_reply() {
    // Give x1 and n1 reciprocal physical neighbours and MAC bindings.
    let x1 = fixture("x1-config.txt").replace("    set local-preference 200\n", "");
    let mut devices = inputs_with(&fixture("n1-config.txt"), &x1);
    let Input::Nxos {
        collected,
        sections,
        ..
    } = &mut devices[0]
    else {
        panic!()
    };
    collected.links.push(rsim_ingest::collected::LinkRow {
        interface: "Ethernet1/1".into(),
        mac: Some("00:00:5e:00:53:11".into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span("n1", "links", "b3", 0),
    });
    collected
        .neighbours
        .push(rsim_ingest::collected::NeighbourRow {
            interface: "Ethernet1/1".into(),
            ip: "198.51.100.2".into(),
            mac: Some("00:00:5e:00:53:22".into()),
            state: None,
            span: row_span("n1", "neighbours", "b2", 0),
        });
    sections.insert("lldp".into(),(br#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
        {"l_port_id":"Eth1/1","sys_name":"x1","chassis_id":"0000.5e00.5322","port_id":"TenGigE0/0/0/0"}]}}"#.to_vec(),"n1/lldp".into()));
    let Input::Iosxr { sections, .. } = &mut devices[1] else {
        panic!()
    };
    let mut interfaces = String::new();
    for (port, addr) in [(0, 2), (1, 5), (2, 9)] {
        interfaces.push_str(&format!("TenGigE0/0/0/{port} is up, line protocol is up\n  Hardware is TenGigE, address is 0000.5e00.532{mac}\n  Internet address is 198.51.100.{addr}/30\n  MTU 1514 bytes, BW 10000000 Kbit (Max: 10000000 Kbit)\n\n",mac=port+2));
    }
    interfaces.push_str("Loopback0 is up, line protocol is up\n  Hardware is Loopback interface(s)\n  Internet address is 192.0.2.1/32\n  MTU 1500 bytes, BW 0 Kbit\n\n");
    for (name, data) in [
        ("interfaces", interfaces.as_str()),
        (
            "arp",
            "Address         Age        Hardware Addr   State      Type  Interface\n198.51.100.1    00:00:41   0000.5e00.5311  Dynamic    ARPA  TenGigE0/0/0/0\n",
        ),
        (
            "lldp",
            "------------------------------------------------\nLocal Interface: TenGigE0/0/0/0\nChassis id: 0000.5e00.5311\nPort id: Ethernet1/1\nSystem Name: n1\n\nTotal entries displayed: 1\n",
        ),
    ] {
        sections.insert(
            name.into(),
            (data.as_bytes().to_vec(), format!("x1/{name}")),
        );
    }
    let edit = "session-down bgp x1 default 192.0.2.2";
    let after = scenario_of(devices.clone(), &BTreeMap::new(), &[edit]).unwrap();
    for e in [assemble(devices), after] {
        let t = e.builder.build().unwrap();
        let h = Header::request(ip("198.51.100.10"), ip("203.0.113.130"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443);
        let a = Executor::new(&t)
            .run(&Query::path(&t, &h).with_ingress("x1", "TenGigE0/0/0/2"))
            .unwrap();
        let branches = a.branches().collect::<Vec<_>>();
        let [branch] = branches.as_slice() else {
            panic!("expected one path")
        };
        assert_eq!(
            branch.verdict.kind(),
            rsim_core::VerdictKind::Drop,
            "{:?}",
            branch
                .steps
                .iter()
                .map(|s| &s.reason.detail)
                .collect::<Vec<_>>()
        );
        let first = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == "x1/route")
            .unwrap();
        assert_eq!(
            first.rib_guard,
            rsim_core::RibGuardFlag::DiffersFromCollected
        );
        assert!(first.reason.detail.contains("198.51.100.1"));
        let last = branch.steps.last().unwrap();
        assert_eq!(last.function.as_str(), "n1/route");
        assert!(last.reason.detail.contains("203.0.113.128/26"));
        assert!(a.reply_for(branch).is_none());
    }
}

#[test]
fn a_scenario_with_bgp_is_the_same_in_2_builds() {
    let texts = [
        "link-down n1:Ethernet1/1",
        "external-route inject n1 default 203.0.113.2 198.51.100.192/26 as-path 64499,64511",
    ];
    let run = || {
        let s = scenario(&texts);
        let links = sessions(&s);
        assert_eq!(links, [pair("x1", "x2"), pair("x1", "x3")]);
        assert!(installed(&s, "n1").contains(&"198.51.100.192/26".to_string()));
        assert!(!installed(&s, "x3").contains(&"203.0.113.64/26".to_string()));
        let routes = all_installed(&s);
        let t = s.builder.build().unwrap();
        let outcomes = [
            ("x3", "TenGigE0/0/0/0", "203.0.113.130", "203.0.113.128/26"),
            ("x3", "TenGigE0/0/0/0", "203.0.113.70", "no route"),
            ("n1", "Ethernet1/3", "198.51.100.200", "198.51.100.192/26"),
        ]
        .map(|(device, iface, dst, expected)| {
            let h = Header::request(ip("203.0.113.70"), ip(dst), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(22);
            let a = Executor::new(&t)
                .run(&Query::path(&t, &h).with_ingress(device, iface))
                .unwrap();
            assert_eq!(a.branch_count(), 1);
            let first = a.branches().next().unwrap();
            let step = first
                .steps
                .iter()
                .find(|step| step.function.as_str() == format!("{device}/route"))
                .unwrap();
            assert!(step.reason.detail.contains(expected), "{:?}", step.reason);
            a
        });
        (links, routes, s.notes, outcomes)
    };
    let (a, b, c, d) = run();
    let (x, y, z, w) = run();
    assert_eq!((a, b, c), (x, y, z));
    for (left, right) in d.iter().zip(&w) {
        delta::same_answer(left, right);
    }
}

/// The steps of the one branch of a packet to `dst` that enters `device` on
/// `ingress`, each with its function, its reason and its provenance.
fn steps(e: Estate, device: &str, ingress: &str, dst: &str) -> Vec<String> {
    let a = route_query(e, device, ingress, dst);
    assert_eq!(a.branch_count(), 1);
    a.branches()
        .next()
        .unwrap()
        .steps
        .iter()
        .map(|s| {
            let spans: Vec<String> = s
                .provenance
                .iter()
                .map(|p| format!("{}:{}-{}", p.file, p.first_line, p.last_line))
                .collect();
            format!("{} {} [{}]", s.function, s.reason.detail, spans.join(", "))
        })
        .collect()
}

#[test]
fn a_replaced_iosxr_config_with_no_local_preference_moves_the_route_and_keeps_the_other_spans() {
    // The candidate has a comment line at the top and no local preference
    // in the policy FROM-N1, so the shorter AS path of x2 wins at x1.
    let line = "    set local-preference 200\n";
    let x1 = fixture("x1-config.txt");
    assert!(x1.contains(line));
    let candidate = format!("! candidate\n{}", x1.replace(line, ""));
    let build = || {
        let layer = Layer::Source(SourcePatch::ReplaceSection {
            device: "x1".into(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text: candidate.clone(),
        });
        let hashes =
            BTreeMap::from([(("x1".to_string(), "config".to_string()), "base".to_string())]);
        assemble_scenario(inputs(), &BTreeMap::new(), &hashes, &[layer])
            .expect("the scenario builds")
    };
    let find = |steps: &[String], f: &str| {
        steps
            .iter()
            .find(|s| s.starts_with(f))
            .cloned()
            .unwrap_or_else(|| panic!("no step {f} in {steps:#?}"))
    };
    let base = steps(assemble(inputs()), "x1", "TenGigE0/0/0/2", "203.0.113.130");
    let now = steps(build(), "x1", "TenGigE0/0/0/2", "203.0.113.130");
    let route = find(&now, "x1/route ");
    assert!(
        route.contains("via 198.51.100.6 on TenGigE0/0/0/1"),
        "{route}"
    );
    assert!(
        route.contains("layer 1: replace-section x1/config:1-1"),
        "{route}"
    );
    assert!(find(&base, "x1/route ").contains("via 198.51.100.1 on TenGigE0/0/0/0"));
    // The interface stanza is the same, so its span has the lines of the
    // base config.
    let ingress = find(&now, "x1/in/TenGigE0/0/0/2 ");
    assert_eq!(ingress, find(&base, "x1/in/TenGigE0/0/0/2 "));
    assert!(ingress.contains("[x1/config:13-15"), "{ingress}");
    assert_eq!(steps(build(), "x1", "TenGigE0/0/0/2", "203.0.113.130"), now);
}

/// The scenario with the config `text` in place of the config of x1.
fn replaced_x1(inputs: Vec<Input>, text: &str) -> Estate {
    let layer = Layer::Source(SourcePatch::ReplaceSection {
        device: "x1".into(),
        section: "config".into(),
        base_blob_hash: "base".into(),
        text: text.into(),
    });
    let hashes = BTreeMap::from([(("x1".to_string(), "config".to_string()), "base".to_string())]);
    assemble_scenario(inputs, &BTreeMap::new(), &hashes, &[layer]).expect("the scenario builds")
}

#[test]
fn a_replaced_config_with_another_remote_as_takes_the_session_down() {
    crate::cases::check!(
        a_replaced_config_with_another_remote_as_takes_the_session_down_case,
        a_replaced_config_with_a_local_as_on_a_session_of_the_twin_is_a_gap,
    );
}

fn a_replaced_config_with_another_remote_as_takes_the_session_down_case() {
    let line = "  remote-as 64501\n";
    let x1 = fixture("x1-config.txt");
    assert_eq!(x1.matches(line).count(), 1);
    let s = replaced_x1(inputs(), &x1.replace(line, "  remote-as 64999\n"));
    assert_eq!(sessions(&s), [pair("x1", "x2"), pair("x1", "x3")]);
    let b = s.bgp_routing.as_ref().unwrap();
    assert!(b.gaps.is_empty(), "{:?}", b.gaps);
    assert!(!installed(&s, "x3").contains(&"203.0.113.64/26".to_string()));
}

fn a_replaced_config_with_a_local_as_on_a_session_of_the_twin_is_a_gap() {
    let line = "  remote-as 64501\n";
    let x1 = fixture("x1-config.txt");
    let s = replaced_x1(
        inputs(),
        &x1.replace(line, "  remote-as 64501\n  local-as 64999\n"),
    );
    let b = s.bgp_routing.as_ref().unwrap();
    assert_eq!(
        b.gaps["n1"],
        ["bgp gap: neighbor 198.51.100.2: the AS of the session differs from the base on n1"]
    );
}

#[test]
fn a_session_that_the_scenario_makes_to_a_peer_with_no_route_is_down() {
    // x3 has no OSPF route of the loopback of x1 after the link-down layer,
    // and the session is shut down in the base.
    let x1 =
        fixture("x1-config.txt").replace("  description x3\n", "  description x3\n  shutdown\n");
    let s = scenario_of(
        inputs_with(&fixture("n1-config.txt"), &x1),
        &BTreeMap::new(),
        &[
            "session-up bgp x3 default 192.0.2.1",
            "link-down x3:TenGigE0/0/0/0",
        ],
    )
    .expect("the scenario builds");
    assert!(
        !sessions(&s).contains(&pair("x1", "x3")),
        "{:?}",
        sessions(&s)
    );
    let b = s.bgp_routing.as_ref().unwrap();
    assert!(b.gaps.is_empty(), "{:?}", b.gaps);
    assert_eq!(installed(&s, "x3"), Vec::<String>::new());
}

#[test]
fn an_unhandled_line_of_a_replaced_iosxr_config_is_unknown_and_in_the_coverage() {
    let line = "interface TenGigE0/0/0/2\n description x3\n";
    let x1 = fixture("x1-config.txt");
    assert_eq!(x1.matches(line).count(), 1);
    let path = "interface */rsim test-line 1";
    let base = assemble(inputs());
    assert!(!base.coverage["x1"].unhandled.contains_key(path));
    let s = replaced_x1(
        inputs(),
        &x1.replace(line, &format!("{line} rsim test-line 1\n")),
    );
    assert_eq!(s.coverage["x1"].unhandled[path], (1, 1));
    let t = s.builder.build().expect("the twin builds");
    let h = Header::request(ip("198.51.100.200"), ip("203.0.113.130"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22);
    let q = Query::path(&t, &h)
        .with_ingress("x1", "TenGigE0/0/0/2")
        .without_reply();
    let a: Answer = Executor::new(&t).run(&q).expect("the query runs");
    assert!(
        matches!(a.verdict(), Some(rsim_core::Verdict::Unknown(_))),
        "{:?}",
        a.verdict()
    );
    let steps: Vec<String> = a
        .branches()
        .next()
        .unwrap()
        .steps
        .iter()
        .map(|s| s.reason.detail.clone())
        .collect();
    assert!(
        steps
            .iter()
            .any(|t| t.contains("options not lowered: rsim test-line 1")),
        "{steps:#?}"
    );
}

#[test]
fn an_ospf_cost_edit_that_keeps_the_same_transport_preserves_the_idle_session() {
    // Change the cost toward x2. Repeating the current hostname would
    // leave the effective configuration and its collected state intact.
    let layer = Layer::Source(SourcePatch::MergeSnippet {
        device: "x1".into(),
        section: "config".into(),
        text: "router ospf CORE\n area 0\n  interface TenGigE0/0/0/1\n   cost 12\n".into(),
    });
    let e = assemble_scenario(inputs(), &x2_idle(), &BTreeMap::new(), &[layer])
        .expect("the scenario builds");
    let b = e.bgp_routing.as_ref().unwrap();
    let shut = |d: &str, n: &str| {
        b.input
            .processes
            .iter()
            .find(|p| p.device == d)
            .unwrap()
            .neighbors[&n.parse::<IpAddr>().unwrap()]
            .shutdown
    };
    assert!(shut("x1", "192.0.2.2") && shut("x2", "192.0.2.1"));
    assert!(!shut("x1", "192.0.2.3"));
    assert!(gaps(&e).iter().all(|g| !g.contains("Idle")));
    assert!(!installed(&e, "n1").contains(&"192.0.2.64/27".to_string()));
}

/// The scenario with `text` merged into the config of x1.
fn merged_x1(text: &str) -> Estate {
    let layer = Layer::Source(SourcePatch::MergeSnippet {
        device: "x1".into(),
        section: "config".into(),
        text: text.into(),
    });
    assemble_scenario(inputs(), &BTreeMap::new(), &BTreeMap::new(), &[layer])
        .expect("the scenario builds")
}

/// The gaps of the BGP calculation of each device.
fn gaps(e: &Estate) -> Vec<String> {
    let b = e.bgp_routing.as_ref().expect("a BGP calculation");
    b.gaps
        .iter()
        .flat_map(|(d, g)| g.iter().map(move |t| format!("{d}: {t}")))
        .collect()
}

/// The BGP prefixes that each device installs.
fn all_installed(e: &Estate) -> Vec<Vec<String>> {
    ["n1", "x1", "x2", "x3"]
        .iter()
        .map(|d| installed(e, d))
        .collect()
}

#[test]
fn an_acl_that_blocks_the_port_179_both_ways_takes_the_session_down() {
    let base = assemble(inputs());
    assert!(installed(&base, "x3").contains(&"203.0.113.64/26".to_string()));
    let build = || {
        merged_x1(
            "ipv4 access-list NO-BGP\n 10 deny tcp any any eq 179\n 20 deny tcp any eq 179 any\n 30 permit ipv4 any any\ninterface TenGigE0/0/0/0\n ipv4 access-group NO-BGP ingress\n",
        )
    };
    let s = build();
    assert_eq!(gaps(&s), Vec::<String>::new());
    let b = s.bgp_routing.as_ref().unwrap();
    for (d, a) in [("x1", "198.51.100.1"), ("n1", "198.51.100.2")] {
        let p = b.input.processes.iter().find(|p| p.device == d).unwrap();
        assert!(p.neighbors[&ip(a)].shutdown, "{d} {a}");
    }
    // The routes of n1 are at no router, and n1 has no route of x2.
    for d in ["x1", "x2", "x3"] {
        assert!(
            !installed(&s, d).contains(&"203.0.113.64/26".to_string()),
            "{d}"
        );
    }
    assert!(!installed(&s, "n1").contains(&"192.0.2.64/27".to_string()));
    // The sessions over the loopbacks stay.
    assert!(installed(&s, "x3").contains(&"192.0.2.64/27".to_string()));
    assert_eq!(all_installed(&build()), all_installed(&s));
}

#[test]
fn an_acl_that_blocks_only_the_packets_to_the_port_179_keeps_the_session() {
    crate::cases::check!(
        an_acl_that_blocks_only_the_packets_to_the_port_179_keeps_the_session_case,
        an_acl_that_does_not_match_the_packets_of_a_session_changes_no_route,
    );
}

fn an_acl_that_blocks_only_the_packets_to_the_port_179_keeps_the_session_case() {
    let s = merged_x1(
        "ipv4 access-list TO-BGP\n 10 deny tcp any any eq 179\n 20 permit ipv4 any any\ninterface TenGigE0/0/0/0\n ipv4 access-group TO-BGP ingress\n",
    );
    assert_eq!(gaps(&s), Vec::<String>::new());
    assert_eq!(all_installed(&s), all_installed(&assemble(inputs())));
    for (device, peer) in [("x1", "198.51.100.1"), ("n1", "198.51.100.2")] {
        let process = s
            .bgp_routing
            .as_ref()
            .unwrap()
            .input
            .processes
            .iter()
            .find(|p| p.device == device)
            .unwrap();
        assert!(!process.neighbors[&ip(peer)].shutdown);
        assert!(sessions(&s).contains(&pair("n1", "x1")));
    }
    let (detail, _) = lookup(s, "x1", "TenGigE0/0/0/2", "203.0.113.70");
    assert!(
        detail.contains("via 198.51.100.1 on TenGigE0/0/0/0"),
        "{detail}"
    );
}

fn an_acl_that_does_not_match_the_packets_of_a_session_changes_no_route() {
    let s = merged_x1(
        "ipv4 access-list NO-SSH\n 10 deny tcp any any eq 22\n 20 permit ipv4 any any\ninterface TenGigE0/0/0/0\n ipv4 access-group NO-SSH ingress\ninterface TenGigE0/0/0/2\n ipv4 access-group NO-SSH ingress\n",
    );
    assert_eq!(gaps(&s), Vec::<String>::new());
    assert_eq!(all_installed(&s), all_installed(&assemble(inputs())));
}

#[test]
fn a_filter_with_an_unknown_result_on_a_session_is_a_gap_of_its_2_ends() {
    let s = merged_x1("interface TenGigE0/0/0/0\n rsim test-line 1\n");
    assert_eq!(
        gaps(&s),
        [
            "n1: bgp gap: neighbor 198.51.100.2: session filters not decided: the result of the filters is not known on n1",
            "x1: bgp gap: neighbor 198.51.100.1: session filters not decided: the result of the filters is not known on x1"
        ]
    );
}

#[test]
fn an_lpts_line_of_a_layer_leaves_the_sessions_of_the_router_not_decided() {
    let s = merged_x1("lpts pifib hardware police\n flow bgp known rate 1000\n");
    let gaps = gaps(&s);
    for g in [
        "n1: bgp gap: neighbor 198.51.100.2: session filters not decided: the filters of the packets of the device itself changed on n1",
        "x1: bgp gap: neighbor 198.51.100.1: session filters not decided: the filters of the packets of the device itself changed on x1",
    ] {
        assert!(gaps.iter().any(|x| x == g), "{gaps:#?}");
    }
    let affected = s
        .control
        .sessions
        .iter()
        .filter(|peer| {
            peer.state == rsim_ingest::control::SessionState::Unknown
                && peer.cause.contains("filter")
        })
        .map(|peer| (peer.device.as_str(), peer.peer))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        affected,
        [
            ("n1", ip("198.51.100.2")),
            ("x1", ip("198.51.100.1")),
            ("x1", ip("192.0.2.2")),
            ("x1", ip("192.0.2.3")),
            ("x2", ip("192.0.2.1")),
            ("x3", ip("192.0.2.1"))
        ]
        .into(),
        "{gaps:?}"
    );
    let baseline = assemble(inputs());
    let outside = ip("203.0.113.2");
    assert_eq!(
        s.control.sessions.iter().find(|p| p.peer == outside),
        baseline.control.sessions.iter().find(|p| p.peer == outside)
    );
}

#[test]
fn an_lpts_line_of_a_layer_leaves_the_ospf_adjacencies_of_the_router_not_decided() {
    let s = merged_x1("lpts pifib hardware police\n flow ospf known rate 1000\n");
    for (d, port) in [("x1", "TenGigE0/0/0/1"), ("x2", "TenGigE0/0/0/0")] {
        let note = format!(
            "ospf-adjacency-not-known default/ospfv2/CORE: adjacency on {port}: session filters not decided: the result of the filters is not known at layer 1: merge-snippet x1/config line 1"
        );
        assert!(s.notes[d].contains(&note), "{:#?}", s.notes[d]);
    }
    let affected = s
        .notes
        .iter()
        .flat_map(|(router, notes)| {
            notes
                .iter()
                .filter(|n| n.starts_with("ospf-adjacency-not-known"))
                .map(move |n| (router.as_str(), n.as_str()))
        })
        .collect::<Vec<_>>();
    // Both endpoints receive both interface diagnostics for a failed adjacency.
    let mut expected = Vec::new();
    for (far, port) in [("x2", "TenGigE0/0/0/1"), ("x3", "TenGigE0/0/0/2")] {
        for d in ["x1", far] {
            for p in [port, "TenGigE0/0/0/0"] {
                expected.push((d,format!("ospf-adjacency-not-known default/ospfv2/CORE: adjacency on {p}: session filters not decided: the result of the filters is not known at layer 1: merge-snippet x1/config line 1")));
            }
        }
    }
    let mut actual = affected
        .into_iter()
        .map(|(d, n)| (d, n.to_owned()))
        .collect::<Vec<_>>();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
}

#[test]
fn a_new_session_to_a_router_with_an_lpts_policy_is_not_decided() {
    use rsim_ingest::session_check::Check;
    let x1 = fixture("x1-config.txt").replace(
        "hostname x1\n",
        "hostname x1\nlpts pifib hardware police\n flow bgp known rate 1000\n!\n",
    );
    let e = assemble(inputs_with(&fixture("n1-config.txt"), &x1));
    let bgp = e.bgp_routing.as_ref().expect("a BGP calculation");
    let twin = e.builder.build().expect("the twin builds");
    let changed = BTreeMap::new();
    let (checks, clear) = Check {
        base: &twin,
        now: &twin,
        changed: &changed,
        igp: &bgp.igp,
        now_igp: &bgp.igp,
        rules: &|_: &str| None,
        word: &|_: &str, _: &str| false,
        bfd: &|_: &str, _| false,
    }
    .new_sessions(&bgp.input.sessions);
    let n1_x1 = |a: &str, b: &str| {
        let mut ends = [a, b];
        ends.sort_unstable();
        ends == ["n1", "x1"]
    };
    assert!(
        !clear.iter().any(|s| n1_x1(&s.a.device, &s.b.device)),
        "{clear:#?}"
    );
    assert!(
        checks
            .iter()
            .any(|c| n1_x1(&c.session.a.device, &c.session.b.device)
                && !c.down
                && c.text == "the result of the filters is not known"),
        "{checks:#?}"
    );
}

#[test]
fn a_scenario_calculation_takes_the_collected_selection_only_with_the_input_of_the_base() {
    let selection = |e: &Estate| {
        let b = e.bgp_routing.as_ref().expect("a BGP calculation");
        b.input.observed.clone()
    };
    let parts = |e: &Estate| {
        let b = e.bgp_routing.as_ref().expect("a BGP calculation");
        let r = b.result.as_deref().expect("a result").as_ref().expect("ok");
        let parts: Vec<_> = r.groups.iter().flat_map(|g| g.parts.clone()).collect();
        parts
    };
    let base = assemble(inputs());
    assert!(!selection(&base).is_empty());
    // An ACL that matches no packet of a session changes no input of BGP.
    let same = merged_x1(
        "ipv4 access-list NO-SSH\n 10 deny tcp any any eq 22\n 20 permit ipv4 any any\ninterface TenGigE0/0/0/0\n ipv4 access-group NO-SSH ingress\n",
    );
    assert_eq!(selection(&same), selection(&base));
    assert_eq!(parts(&same), parts(&base));
    // The pass of a scenario keeps no read.
    assert!(same.bgp_routing.as_ref().unwrap().reads.is_empty());
    // Both changes invalidate every choice inside AS 64502. Only n1's
    // independent external seed can remain through an extra round.
    let outside = selection(&base)
        .into_iter()
        .filter(|o| o.device == "n1" && o.key.prefix.to_string() == "198.51.100.128/25")
        .collect::<Vec<_>>();
    assert_eq!(outside.len(), 1);
    assert_eq!(outside[0].next_hops, [ip("203.0.113.2")].into());
    for edit in [
        "session-down bgp x1 default 192.0.2.2",
        "link-down x1:TenGigE0/0/0/1",
    ] {
        assert_eq!(selection(&scenario(&[edit])), outside);
        let down = scenario(&[edit, "session-down bgp n1 default 203.0.113.2"]);
        assert!(selection(&down).is_empty());
        assert!(down.bgp_routing.as_ref().unwrap().input.seeds.is_empty());
    }
}

fn snippet(device: &str, text: &str) -> Layer {
    Layer::Source(SourcePatch::MergeSnippet {
        device: device.into(),
        section: "config".into(),
        text: text.into(),
    })
}

#[test]
fn an_acl_that_blocks_ospf_takes_the_adjacency_down_on_a_router_with_a_default_route() {
    let mut inputs = inputs();
    for i in &mut inputs {
        if let Input::Iosxr { name, sections, .. } = i
            && name == "x1"
        {
            let rib = fixture("x1-rib.txt").replace(
                "L    192.0.2.1/32",
                "S*   0.0.0.0/0 [1/0] via 198.51.100.1, 1d00h\nL    192.0.2.1/32",
            );
            sections.insert("rib".into(), (rib.into_bytes(), "x1/rib".into()));
        }
    }
    let layer = snippet(
        "x1",
        "ipv4 access-list NO-OSPF\n 10 deny ospf any any\n 20 permit ipv4 any any\ninterface TenGigE0/0/0/1\n ipv4 access-group NO-OSPF ingress\n",
    );
    let s = assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &[layer])
        .expect("the scenario builds");
    assert_eq!(gaps(&s), Vec::<String>::new());
    assert_eq!(installed(&s, "x2"), Vec::<String>::new());
    assert!(s.notes["x1"].contains(
        &"ospf adjacency on TenGigE0/0/0/1: the filters of the scenario take it down".to_string()
    ));
}

#[test]
fn a_new_session_whose_packets_have_no_known_result_is_a_gap_with_a_filter_layer() {
    let neighbor = |a: &str| {
        format!(
            "router bgp 64502\n neighbor {a}\n  remote-as 64502\n  update-source Loopback0\n  address-family ipv4 unicast\n"
        )
    };
    let acl = "ipv4 access-list T\n 10 permit ipv4 any any\n";
    let build = |x2: &str| {
        let layers = [snippet("x2", x2), snippet("x3", &neighbor("192.0.2.2"))];
        assemble_scenario(inputs(), &BTreeMap::new(), &BTreeMap::new(), &layers)
            .expect("the scenario builds")
    };
    assert_eq!(gaps(&build(&neighbor("192.0.2.3"))), Vec::<String>::new());
    // The ARP table of x1 has no row of x2 or x3, so the packets between the
    // loopbacks of x2 and x3 have no known result.
    assert_eq!(
        gaps(&build(&format!("{acl}{}", neighbor("192.0.2.3")))),
        [
            "x2: bgp gap: neighbor 192.0.2.3: session filters not decided: the result of the filters is not known on x2",
            "x3: bgp gap: neighbor 192.0.2.2: session filters not decided: the result of the filters is not known on x3"
        ]
    );
}

#[test]
fn a_class_with_no_step_at_a_device_with_a_changed_filter_is_not_decided() {
    use rsim_ingest::session_check::{Changed, Check};
    let e = assemble(inputs());
    let bgp = e.bgp_routing.as_ref().expect("a BGP calculation");
    // This twin has no interface Ethernet1/1 of n1, so no packet starts there.
    let n1 = fixture("n1-config.txt").replace(
        "interface Ethernet1/1\n  description x1\n  no switchport\n  ip address 198.51.100.1/30\n  no shutdown\n",
        "",
    );
    let other = assemble(inputs_with(&n1, &fixture("x1-config.txt")));
    let twin = other.builder.build().expect("the twin builds");
    let check = |device: &str| {
        let changed = BTreeMap::from([(
            device.to_string(),
            Changed {
                spans: vec![row_span(device, "config", "b1", 0)],
                own: false,
            },
        )]);
        let found = Check {
            base: &twin,
            now: &twin,
            changed: &changed,
            igp: &bgp.igp,
            now_igp: &bgp.igp,
            rules: &|_: &str| None,
            word: &|_: &str, _: &str| false,
            bfd: &|_: &str, _| false,
        }
        .sessions(&bgp.input.sessions);
        found
            .iter()
            .map(|f| {
                (
                    f.session.a.device.clone(),
                    f.session.b.device.clone(),
                    f.down,
                    f.text.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        check("n1"),
        [(
            "n1".to_string(),
            "x1".to_string(),
            false,
            "the result of the filters is not known".to_string()
        )]
    );
    assert_eq!(check("x3").iter().filter(|f| f.0 == "n1").count(), 0);
}

/// Model settled BFD after both directions were delivering control
/// packets. The scenario engine has no elapsed-time or timer input.
fn settled_bfd(nx: &str, xr: &str, active: bool) {
    let devices = inputs_with(nx, xr);
    let control = Layer::Source(SourcePatch::MergeSnippet {
        device: "x1".into(),
        section: "config".into(),
        text: "ipv4 access-list NO-BFD\n 10 deny udp any any eq 3784\n 20 permit ipv4 any any\ninterface TenGigE0/0/0/0\n ipv4 access-group NO-BFD ingress\n".into(),
    });
    let reverse = Layer::Source(SourcePatch::MergeSnippet {
        device: "n1".into(),
        section: "config".into(),
        text: "ip access-list NO-BFD\n  10 deny udp any any eq 3784\n  20 permit ip any any\ninterface Ethernet1/1\n  ip access-group NO-BFD in\n".into(),
    });
    for layer in [None, Some(control), Some(reverse), None] {
        let live = layer.is_none() || !active;
        let s = assemble_scenario(
            devices.clone(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            layer.as_slice(),
        )
        .unwrap();
        assert_eq!(gaps(&s), Vec::<String>::new());
        let links = sessions(&s);
        assert_eq!(links.contains(&pair("n1", "x1")), live, "{:?}", s.notes);
        for peer in ["x2", "x3"] {
            assert!(links.contains(&pair("x1", peer)));
        }
        for device in ["x1", "x2", "x3"] {
            assert_eq!(
                installed(&s, device).iter().any(|r| r == "203.0.113.64/26"),
                live
            );
        }
        assert!(installed(&s, "x1").iter().any(|r| r == "192.0.2.64/27"));
        assert_eq!(
            s.notes["x1"].iter().any(|n| n.contains(
                "neighbor 198.51.100.1: the filters of the scenario take the session down"
            )),
            !live
        );
        let (detail, _) = lookup(s, "x1", "TenGigE0/0/0/1", "203.0.113.70");
        assert!(
            detail.contains(if live { "via 198.51.100.1" } else { "no route" }),
            "{detail}"
        );
    }
}

fn nx_with_bfd() -> String {
    fixture("n1-config.txt").replace("    description x1\n", "    description x1\n    bfd\n")
}

#[test]
fn an_acl_that_blocks_bfd_takes_down_only_neighbors_with_bfd_configured() {
    let nx = fixture("n1-config.txt");
    let xr = fixture("x1-config.txt");
    let global = xr.replace("hostname x1\n", "hostname x1\nbfd\n!\n");
    let direct = xr.replace(
        "  description n1\n",
        "  description n1\n  bfd fast-detect\n",
    );
    settled_bfd(&nx, &global, false);
    settled_bfd(&nx, &direct, false);
    settled_bfd(&nx_with_bfd(), &xr, false);
    settled_bfd(&nx_with_bfd(), &direct, true);
}

#[test]
fn an_acl_that_blocks_ospf_takes_the_adjacency_down() {
    let build = || {
        merged_x1(
            "ipv4 access-list NO-OSPF\n 10 deny ospf any any\n 20 permit ipv4 any any\ninterface TenGigE0/0/0/1\n ipv4 access-group NO-OSPF ingress\n",
        )
    };
    let s = build();
    assert_eq!(gaps(&s), Vec::<String>::new());
    // The loopbacks of x1 and x2 have no route to each other, so their
    // session is down and the network of x2 is at no other device.
    assert_eq!(installed(&s, "x2"), Vec::<String>::new());
    for d in ["n1", "x1", "x3"] {
        assert!(
            !installed(&s, d).contains(&"192.0.2.64/27".to_string()),
            "{d}"
        );
    }
    assert!(installed(&s, "x3").contains(&"203.0.113.64/26".to_string()));
    assert_eq!(all_installed(&build()), all_installed(&s));
}

#[test]
fn a_filter_with_an_unknown_result_on_an_adjacency_makes_the_lsas_of_its_2_routers_unknown() {
    let s = merged_x1("interface TenGigE0/0/0/1\n rsim test-line 1\n");
    for (d, port) in [("x1", "TenGigE0/0/0/1"), ("x2", "TenGigE0/0/0/0")] {
        let note = format!(
            "ospf-adjacency-not-known default/ospfv2/CORE: adjacency on {port}: session filters not decided: the result of the filters is not known at layer 1: merge-snippet x1/config line 1"
        );
        assert!(s.notes[d].contains(&note), "{:#?}", s.notes[d]);
    }
    // The gaps of the sessions of x1 cover the component of the 4 routers.
    assert_eq!(all_installed(&s), vec![Vec::<String>::new(); 4]);
    for d in ["x1", "x2"] {
        assert!(
            !s.notes[d]
                .iter()
                .any(|n| n.starts_with("ospf-unhandled-line")),
            "{:#?}",
            s.notes[d]
        );
    }
    let b = s.bgp_routing.as_ref().expect("a BGP calculation");
    let ospf = |d: &str, prefix: &str| {
        let p: rsim_core::Prefix = prefix.parse().unwrap();
        b.igp[&(d.to_string(), "default".to_string())]
            .ospf
            .get(&p)
            .cloned()
    };
    // x1 keeps its adjacency with x3. A path of x3 over the link of x1 and
    // x2 costs at least 20.
    assert_eq!(ospf("x3", "192.0.2.1/32"), Some(Ok(11)));
    assert!(!matches!(ospf("x3", "192.0.2.2/32"), Some(Ok(_))));
    assert!(!matches!(ospf("x2", "192.0.2.1/32"), Some(Ok(_))));
    // The session of x1 and x2 runs over TenGigE0/0/0/1 of x1, so its
    // filters are not decided. With the adjacency, x1 reaches x2 at 10 and
    // 192.0.2.2/32 at 11, x2 reaches x1 at 10 and x3 at 20, and x3 reaches x2
    // at 20. The route of x1 to 192.0.2.3/32 at 11 and of x3 to 192.0.2.1/32
    // at 11 stay. The collected route of x1 to 192.0.2.2/32 and of x2 to
    // 192.0.2.1/32 has no computed route and is in the gap. The first gap of
    // the sorted database names the end of x2.
    let gap = "database gap: adjacency on TenGigE0/0/0/0: session filters not decided: the result of the filters is not known at layer 1: merge-snippet x1/config line 1";
    let filters = "session filters not decided: the result of the filters is not known";
    let to_x2 = format!("route 192.0.2.2/32 unknown: {gap}");
    let to_x1 = format!("route 192.0.2.1/32 unknown: {gap}");
    assert_eq!(
        gaps(&s),
        [
            format!("x1: bgp gap: neighbor 192.0.2.2: {filters} on x1"),
            format!("x1: bgp gap: neighbor 192.0.2.2: session transport not known: {to_x2} on x1"),
            format!("x2: bgp gap: neighbor 192.0.2.1: {filters} on x2"),
            format!("x2: bgp gap: neighbor 192.0.2.1: session transport not known: {to_x1} on x2"),
        ]
    );
    // The fixture has no collected session rows. A session that no layer
    // marks keeps the row of the base.
    use rsim_ingest::control::SessionState;
    let base = assemble(inputs());
    let row = |e: &Estate, d: &str, peer: &str| {
        let peer: std::net::IpAddr = peer.parse().unwrap();
        e.control
            .sessions
            .iter()
            .find(|x| x.device == d && x.peer == peer)
            .map(|x| (x.state, x.cause.clone(), x.layer))
    };
    let not_collected = Some((
        SessionState::Unknown,
        "session state not collected".to_string(),
        false,
    ));
    for (d, peer) in [
        ("x3", "192.0.2.1"),
        ("x1", "192.0.2.3"),
        ("x1", "198.51.100.1"),
        ("n1", "198.51.100.2"),
    ] {
        assert_eq!(row(&s, d, peer), not_collected, "{d} {peer}");
        assert_eq!(row(&s, d, peer), row(&base, d, peer), "{d} {peer}");
    }
    let transport = |why: &str| {
        Some((
            SessionState::Unknown,
            format!("session transport not known: {why}"),
            true,
        ))
    };
    assert_eq!(row(&s, "x1", "192.0.2.2"), transport(&to_x2));
    assert_eq!(row(&s, "x2", "192.0.2.1"), transport(&to_x1));
    // The OSPF routes that the adjacency can change.
    let unknown = |d: &str, prefix: &str| {
        let p: rsim_core::Prefix = prefix.parse().unwrap();
        b.igp[&(d.to_string(), "default".to_string())]
            .gap_prefixes
            .contains_key(&p)
    };
    for (d, prefix, open) in [
        ("x1", "192.0.2.2/32", true),
        ("x1", "192.0.2.3/32", false),
        ("x3", "192.0.2.2/32", true),
        ("x3", "192.0.2.1/32", false),
        ("x3", "198.51.100.4/30", false),
        ("x2", "192.0.2.1/32", true),
        ("x2", "192.0.2.3/32", true),
        ("x2", "198.51.100.8/30", true),
    ] {
        assert_eq!(unknown(d, prefix), open, "{d} {prefix}");
    }
    assert_eq!(ospf("x1", "192.0.2.3/32"), Some(Ok(11)));
    assert_eq!(ospf("x3", "198.51.100.4/30"), Some(Ok(20)));
}

#[test]
fn a_patch_that_deletes_a_line_of_an_iosxr_policy_moves_the_route() {
    use rsim_ingest::scenario::{StanzaOp, Step};
    let layer = Layer::Source(SourcePatch::PatchStanza {
        device: "x1".into(),
        section: "config".into(),
        path: vec![
            Step::new("route-policy FROM-N1"),
            Step::new("if destination in ANYCAST then"),
            Step::new("set local-preference 200"),
        ],
        op: StanzaOp::Delete,
    });
    let build = || {
        assemble_scenario(
            inputs(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            std::slice::from_ref(&layer),
        )
        .expect("the scenario builds")
    };
    let now = steps(build(), "x1", "TenGigE0/0/0/2", "203.0.113.130");
    let route = now.iter().find(|s| s.starts_with("x1/route ")).unwrap();
    assert!(
        route.contains("via 198.51.100.6 on TenGigE0/0/0/1"),
        "{route}"
    );
    assert!(
        route.contains("layer 1: patch-stanza x1/config:1-1"),
        "{route}"
    );
    let ingress = now
        .iter()
        .find(|s| s.starts_with("x1/in/TenGigE0/0/0/2 "))
        .unwrap();
    assert!(ingress.contains("[x1/config:13-15"), "{ingress}");
    assert_eq!(steps(build(), "x1", "TenGigE0/0/0/2", "203.0.113.130"), now);
}

#[test]
fn a_reflected_route_of_a_client_with_no_router_id_makes_its_group_not_computed() {
    let mut inputs = inputs();
    for i in &mut inputs {
        if let Input::Iosxr { name, config, .. } = i
            && name == "x2"
        {
            *config = String::from_utf8(config.clone())
                .unwrap()
                .replace(" bgp router-id 192.0.2.2\n", "")
                .into_bytes();
        }
    }
    let e = assemble(inputs);
    let b = e.bgp_routing.as_ref().unwrap();
    assert!(b.gaps.is_empty(), "{:?}", b.gaps);
    for d in ["n1", "x1", "x3"] {
        let r = row(&e, d, "192.0.2.64/27");
        assert_eq!(r.0, Category::NotComputed, "{d}: {r:?}");
        assert!(r.1.starts_with("convergence not determined"), "{d}: {r:?}");
    }
    assert!(
        row(&e, "x3", "192.0.2.64/27")
            .1
            .contains("router id not known")
    );
}

/// The section `bgp_routes` of n1 from the text of `n1-routes.json` after
/// `edit`.
fn n1_section(
    edit: impl Fn(&mut serde_json::Value),
) -> BTreeMap<String, BTreeMap<String, Section>> {
    let mut v: serde_json::Value = serde_json::from_str(&fixture("n1-routes.json")).unwrap();
    edit(&mut v);
    let section = Section::Fresh(v.to_string().into_bytes(), "n1/bgp_routes".into());
    BTreeMap::from([(
        "n1".to_string(),
        BTreeMap::from([(rsim_ingest::bgp_routes::ROUTES.to_string(), section)]),
    )])
}

/// The prefix rows of the received table of `v`.
fn received_rows(v: &mut serde_json::Value) -> &mut Vec<serde_json::Value> {
    v["default"]["203.0.113.2"]["received-routes"]["answer"]["TABLE_vrf"]["ROW_vrf"][0]["TABLE_afi"]
        ["ROW_afi"][0]["TABLE_safi"]["ROW_safi"][0]["TABLE_prefix"]["ROW_prefix"]
        .as_array_mut()
        .unwrap()
}

/// The inputs with the next hop and the interface of the collected route of
/// n1 of `prefix` replaced.
fn n1_route_via(inputs: &mut [Input], prefix: &str, hop: &str, iface: &str) {
    if let Input::Nxos { collected, .. } = &mut inputs[0] {
        for r in &mut collected.routes {
            if r.prefix == prefix {
                r.next_hop = Some(hop.into());
                r.interface = Some(iface.into());
            }
        }
    }
}

#[test]
fn a_route_of_an_outside_reflector_with_a_next_hop_inside_the_twin_is_seeded() {
    crate::cases::check!(
        a_route_of_an_outside_reflector_with_a_next_hop_inside_the_twin_is_seeded_case,
        the_received_table_of_an_ibgp_peer_outside_the_twin_keeps_the_local_preference,
    );
}

fn a_route_of_an_outside_reflector_with_a_next_hop_inside_the_twin_is_seeded_case() {
    // 203.0.113.2 is an iBGP route reflector outside the twin. Its paths
    // have the third-party next hop 198.51.100.2 of x1. x1 drops the
    // paths from n1 with its own address as the next hop.
    let n1 = fixture("n1-config.txt")
        .replace("    remote-as 64499\n", "    remote-as 64501\n")
        .replace("      route-map FROM-ISP in\n", "");
    let mut inputs = inputs_with(&n1, &fixture("x1-config.txt"));
    n1_route_via(
        &mut inputs,
        "198.51.100.128/25",
        "198.51.100.2",
        "Ethernet1/1",
    );
    let tables = n1_section(|v| {
        for row in received_rows(v) {
            for p in row["TABLE_path"]["ROW_path"].as_array_mut().unwrap() {
                p["ipnexthop"] = serde_json::json!("198.51.100.2");
            }
        }
    });
    let e = assemble_with(inputs, &tables);
    let seeds = &e.bgp_routing.as_ref().unwrap().input.seeds;
    assert!(
        seeds.iter().any(|s| s.device == "n1"
            && s.vrf == "default"
            && s.neighbor == ip("203.0.113.2")
            && s.key.prefix.to_string() == "198.51.100.128/25"
            && s.path.next_hop == Some(ip("198.51.100.2"))
            && s.received
            && s.path
                .spans
                .iter()
                .any(|span| span.file.starts_with("n1/bgp_routes"))),
        "{seeds:?}"
    );
    let r = row(&e, "n1", "198.51.100.128/25");
    assert_eq!(r.0, Category::Seeded, "{r:?}");
}

#[test]
fn a_collected_route_through_an_outside_peer_with_a_best_path_from_inside_has_a_differ_row() {
    // The received table of the peer outside the twin holds 192.0.2.64/27,
    // which the import policy of n1 denies, and the collected route goes
    // through that peer. The computed best path comes from x1.
    let mut inputs = inputs();
    n1_route_via(&mut inputs, "192.0.2.64/27", "203.0.113.2", "Ethernet1/2");
    let tables = n1_section(|v| {
        let rows = received_rows(v);
        let mut extra = rows[0].clone();
        extra["ipprefix"] = serde_json::json!("192.0.2.64/27");
        rows.push(extra);
    });
    let e = assemble_with(inputs, &tables);
    let r = row(&e, "n1", "192.0.2.64/27");
    assert_eq!(r.0, Category::Differ, "{r:?}");
    assert_eq!(r.2, ["198.51.100.2@Ethernet1/1"]);
}

fn the_received_table_of_an_ibgp_peer_outside_the_twin_keeps_the_local_preference() {
    let n1 = fixture("n1-config.txt")
        .replace("    remote-as 64499\n", "    remote-as 64501\n")
        .replace("      route-map FROM-ISP in\n", "");
    let text =
        fixture("n1-routes.json").replace("\"localpref\": \"100\"", "\"localpref\": \"250\"");
    let section = Section::Fresh(text.into_bytes(), "n1/bgp_routes".into());
    let tables = BTreeMap::from([(
        "n1".to_string(),
        BTreeMap::from([(rsim_ingest::bgp_routes::ROUTES.to_string(), section)]),
    )]);
    let e = assemble_with(inputs_with(&n1, &fixture("x1-config.txt")), &tables);
    let seeds = &e.bgp_routing.as_ref().unwrap().input.seeds;
    assert!(!seeds.is_empty());
    for s in seeds {
        assert!(s.received, "{s:?}");
        assert_eq!(s.path.local_pref, Some(250), "{s:?}");
    }
}

/// The inputs with the static route line `line` in the config of x3.
fn with_x3_static(line: &str) -> Vec<Input> {
    let mut inputs = inputs();
    for i in &mut inputs {
        if let Input::Iosxr { name, config, .. } = i
            && name == "x3"
        {
            *config = String::from_utf8(config.clone())
                .unwrap()
                .replace(
                    "router bgp 64502\n",
                    &format!("router static\n address-family ipv4 unicast\n  {line}\n !\n!\nrouter bgp 64502\n"),
                )
                .into_bytes();
        }
    }
    inputs
}

#[test]
fn a_floating_static_route_of_the_config_leaves_the_ospf_cost_of_the_next_hop() {
    use rsim_routing::bgp::Resolution;
    let cost = |inputs: Vec<Input>| {
        let e = assemble(inputs);
        let b = e.bgp_routing.unwrap();
        b.igp[&("x3".to_string(), "default".to_string())].resolve(ip("192.0.2.2"))
    };
    assert_eq!(cost(inputs()), Resolution::Resolved { cost: 21 });
    assert_eq!(
        cost(with_x3_static("192.0.2.2/32 198.51.100.9 250")),
        Resolution::Resolved { cost: 21 }
    );
    assert_eq!(
        cost(with_x3_static("192.0.2.2/32 198.51.100.9")),
        Resolution::Resolved { cost: 0 }
    );
}

/// `config` with the IPv6 addresses `v6` after the IPv4 address lines
/// `v4`, and a `router ospfv3 CORE` process with the router ID `rid` on
/// the interfaces `ifaces`.
fn with_ospfv3(config: &str, v6: &[(&str, &str)], rid: &str, ifaces: &[&str]) -> String {
    let mut out = config.to_string();
    for (v4, a) in v6 {
        let line = format!(" ipv4 address {v4}\n");
        out = out.replace(&line, &format!("{line} ipv6 address {a}\n"));
    }
    let mut ospf = format!("router ospfv3 CORE\n router-id {rid}\n area 0\n");
    for i in ifaces {
        ospf.push_str(&format!("  interface {i}\n  !\n"));
    }
    ospf.push_str(" !\n!\n");
    out.replace("router bgp 64502\n", &format!("{ospf}router bgp 64502\n"))
}

#[test]
fn an_ipv6_next_hop_learned_by_ospfv3_does_not_resolve_through_another_route() {
    let x1 = with_ospfv3(
        &fixture("x1-config.txt"),
        &[
            ("192.0.2.1 255.255.255.255", "2001:db8::1/128"),
            ("198.51.100.5 255.255.255.252", "2001:db8:5::1/64"),
            ("198.51.100.9 255.255.255.252", "2001:db8:9::1/64"),
        ],
        "192.0.2.1",
        &["Loopback0", "TenGigE0/0/0/1", "TenGigE0/0/0/2"],
    );
    let mut inputs = inputs_with(&fixture("n1-config.txt"), &x1);
    for i in &mut inputs {
        if let Input::Iosxr { name, config, .. } = i {
            let text = String::from_utf8(config.clone()).unwrap();
            let text = match name.as_str() {
                "x2" => with_ospfv3(
                    &text,
                    &[
                        ("192.0.2.2 255.255.255.255", "2001:db8::2/128"),
                        ("198.51.100.6 255.255.255.252", "2001:db8:5::2/64"),
                    ],
                    "192.0.2.2",
                    &["Loopback0", "TenGigE0/0/0/0"],
                ),
                "x3" => with_ospfv3(
                    &text,
                    &[
                        ("192.0.2.3 255.255.255.255", "2001:db8::3/128"),
                        ("198.51.100.10 255.255.255.252", "2001:db8:9::2/64"),
                    ],
                    "192.0.2.3",
                    &["Loopback0", "TenGigE0/0/0/0"],
                ),
                _ => text,
            };
            *config = text.into_bytes();
        }
    }
    let incomplete = assemble(inputs.clone());
    let t = &incomplete.bgp_routing.as_ref().unwrap().igp[&("x3".into(), "default".into())];
    let absent = t.resolve(ip("2001:db8::2"));
    assert!(
        matches!(&absent,rsim_routing::bgp::Resolution::Unknown(why) if why.contains("ospfv3 database gap: router LSA 192.0.2.3")),
        "{absent:?}"
    );
    for i in &mut inputs {
        if let Input::Iosxr {
            name,
            config,
            collected,
            ..
        } = i
        {
            use rsim_routing::ospf::{BACKBONE, Database, Interface, Neighbor, Version};
            let mut db = Database::new(Version::V3, "default", "CORE");
            let id = name[1..].parse::<u32>().unwrap();
            db.router_id = Some(format!("192.0.2.{id}").parse().unwrap());
            let peers = match id {
                1 => vec![(1, 2), (2, 3)],
                2 | 3 => vec![(0, 1)],
                _ => unreachable!(),
            };
            for (port, other) in peers {
                let interface = format!("TenGigE0/0/0/{port}");
                db.interfaces.push(Interface {
                    name: interface.clone(),
                    area: Some(BACKBONE),
                    address: Some((ip(&format!("fe80::{id}")), None)),
                    prefixes: vec![],
                    extra_addresses: vec![],
                    interface_id: Some(port + 1),
                    cost: Some(10),
                    span: rsim_core::SourceSpan::row(format!("{name}/ospfv3_interfaces"), port + 1),
                });
                db.neighbors.push(Neighbor {
                    router_id: format!("192.0.2.{other}").parse().unwrap(),
                    address: Some(ip(&format!("fe80::{other}"))),
                    interface: Some(interface),
                    state: Some("Full".into()),
                    span: rsim_core::SourceSpan::row(format!("{name}/ospfv3_neighbors"), port + 1),
                });
            }
            collected.ospf = Some(rsim_ingest::ospf::DeviceOspf::built(vec![db]));
            let text = String::from_utf8(config.clone()).unwrap();
            let Some((head, tail)) = text.split_once("router ospfv3 CORE") else {
                unreachable!()
            };
            let tail = tail
                .replacen(
                    "  interface Loopback0\n  !",
                    "  interface Loopback0\n   cost 1\n  !",
                    1,
                )
                .replace(
                    "  interface TenGigE0/0/0/0\n  !",
                    "  interface TenGigE0/0/0/0\n   cost 10\n   network point-to-point\n  !",
                )
                .replace(
                    "  interface TenGigE0/0/0/1\n  !",
                    "  interface TenGigE0/0/0/1\n   cost 10\n   network point-to-point\n  !",
                )
                .replace(
                    "  interface TenGigE0/0/0/2\n  !",
                    "  interface TenGigE0/0/0/2\n   cost 10\n   network point-to-point\n  !",
                );
            *config = format!("{head}router ospfv3 CORE{tail}").into_bytes();
        }
    }
    let e = assemble(inputs);
    let b = e.bgp_routing.unwrap();
    let t = &b.igp[&("x3".to_string(), "default".to_string())];
    let lo: rsim_core::Prefix = "2001:db8::2/128".parse().unwrap();
    assert_eq!(
        t.ospf.get(&lo),
        Some(&Ok(21)),
        "{:?} {:?}",
        t.ospf,
        t.incomplete
    );
    assert_eq!(
        t.resolve(ip("2001:db8::2")),
        rsim_routing::bgp::Resolution::Resolved { cost: 21 }
    );
    assert_eq!(t.has_route(lo), Some(true));
    let hops = t.routes[&lo].next_hops();
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].interface.as_str(), "TenGigE0/0/0/0");
}

/// The sessions of the control summary with a state from a layer, as the
/// device, the peer, the state and the cause.
fn layer_sessions(e: &Estate) -> Vec<(String, String, &'static str, String)> {
    e.control
        .sessions
        .iter()
        .filter(|s| s.layer)
        .map(|s| {
            (
                s.device.clone(),
                s.peer.to_string(),
                s.state.name(),
                s.cause.clone(),
            )
        })
        .collect()
}

#[test]
fn the_control_summary_has_each_session_and_the_state_that_a_layer_gives() {
    let base = assemble(inputs());
    assert!(layer_sessions(&base).is_empty());
    // Each configured neighbour with an address is a row, and a neighbour
    // outside the twin has no far device.
    let outside: Vec<&rsim_ingest::control::Session> = base
        .control
        .sessions
        .iter()
        .filter(|s| s.far.is_none())
        .collect();
    assert_eq!(outside.len(), 1, "{:#?}", base.control.sessions);
    assert_eq!(
        (outside[0].device.as_str(), outside[0].peer),
        ("n1", ip("203.0.113.2"))
    );
    assert!(
        base.control.sessions.len() > 6,
        "{:#?}",
        base.control.sessions
    );
    assert_eq!(base.control.convergence[0].scope, "bgp");
    assert_eq!(base.control.convergence[0].state, "converged");

    let row = |d: &str, a: &str, state: &'static str, cause: &str| {
        (d.to_string(), a.to_string(), state, cause.to_string())
    };
    let layer = "session-down bgp x1 default 192.0.2.2";
    let s = scenario(&[layer]);
    assert_eq!(
        layer_sessions(&s),
        [
            row("x1", "192.0.2.2", "down", layer),
            row("x2", "192.0.2.1", "down", layer)
        ]
    );
    let s = scenario(&["session-down bgp n1 default 203.0.113.2"]);
    assert_eq!(
        layer_sessions(&s),
        [row(
            "n1",
            "203.0.113.2",
            "down",
            "session-down bgp n1 default 203.0.113.2"
        )]
    );
    let s = scenario(&["link-down n1:Ethernet1/1"]);
    assert_eq!(
        layer_sessions(&s),
        [
            row("n1", "198.51.100.2", "down", "interface down"),
            row("x1", "198.51.100.1", "down", "interface down")
        ]
    );
    let s = scenario(&["link-down x1:TenGigE0/0/0/1"]);
    assert_eq!(
        layer_sessions(&s),
        [
            row("x1", "192.0.2.2", "down", "no route to the peer"),
            row("x2", "192.0.2.1", "down", "no route to the peer")
        ]
    );
    let s = scenario(&["device-down x2"]);
    let down: Vec<_> = layer_sessions(&s);
    assert!(
        down.iter()
            .all(|r| r.2 == "down" && r.3 == "device-down x2"),
        "{down:#?}"
    );
    assert!(
        down.iter().any(|r| r.0 == "x1" && r.1 == "192.0.2.2"),
        "{down:#?}"
    );
    // The adjacencies of a device that is down are not in the summary.
    assert!(base.control.adjacencies.iter().any(|a| a.device == "x2"));
    assert!(!s.control.adjacencies.iter().any(|a| a.device == "x2"));
    assert!(s.control.adjacencies.len() < base.control.adjacencies.len());
}

#[test]
fn the_short_interface_name_of_a_static_route_resolves_to_the_config_name() {
    let e = assemble(with_x3_static("192.0.2.77/32 Te0/0/0/0"));
    let (_, _, hops) = row(&e, "x3", "192.0.2.77/32");
    assert!(hops == ["TenGigE0/0/0/0"], "{hops:?}");
}

/// The build of the layers on a held base of `inputs()` and the full build
/// of the same layers. The 2 builds must give the same estate.
fn on_held_base(layers: &[Layer], hashes: &BTreeMap<(String, String), String>) -> (Estate, Estate) {
    let tables = x1_tables();
    let twin = assemble_with(inputs(), &tables)
        .builder
        .build()
        .expect("the twin builds");
    let base = estate::assemble_base(inputs(), &tables, &twin).unwrap();
    let full =
        estate::assemble_scenario(inputs(), &tables, hashes, layers).expect("the scenario builds");
    let on = estate::assemble_scenario_on(&base, &twin, inputs(), &tables, hashes, layers)
        .expect("the scenario builds");
    delta::same(&full, &on, &twin);
    assert_eq!(full.reused, Reused::default());
    (full, on)
}

fn names(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|x| x.to_string()).collect()
}

#[test]
fn a_build_on_the_held_base_takes_the_parse_and_the_first_lowering_of_each_unchanged_device() {
    crate::cases::check!(a_build_on_the_held_base_takes_the_parse_and_the_first_lowering_of_each_unchanged_device_case, a_link_down_on_a_far_device_that_changes_no_input_of_n1_takes_its_final_lowering_from_the_held_base,);
}

fn a_build_on_the_held_base_takes_the_parse_and_the_first_lowering_of_each_unchanged_device_case() {
    let layers = [Layer::parse("link-down n1:Ethernet1/3").unwrap()];
    let (_, on) = on_held_base(&layers, &BTreeMap::new());
    assert_eq!(on.reused.parsed, names(&["n1", "x1", "x2", "x3"]));
    assert_eq!(on.reused.summaries, names(&["x1", "x2", "x3"]));
    let x1 = fixture("x1-config.txt").replace("  remote-as 64501\n", "  remote-as 64999\n");
    let layer = Layer::Source(SourcePatch::ReplaceSection {
        device: "x1".into(),
        section: "config".into(),
        base_blob_hash: "base".into(),
        text: x1,
    });
    let hashes = BTreeMap::from([(("x1".to_string(), "config".to_string()), "base".to_string())]);
    let (full, on) = on_held_base(&[layer], &hashes);
    assert_eq!(on.reused.parsed, names(&["n1", "x2", "x3"]));
    assert_eq!(on.reused.summaries, names(&["n1", "x2", "x3"]));
    assert_eq!(sessions(&on), sessions(&full));
}

fn a_link_down_on_a_far_device_that_changes_no_input_of_n1_takes_its_final_lowering_from_the_held_base()
 {
    let layers = [Layer::parse("link-down x3:TenGigE0/0/0/0").unwrap()];
    let (fresh, on) = on_held_base(&layers, &BTreeMap::new());
    assert_eq!(on.reused.lowered, names(&["n1"]));
    for e in [fresh, on] {
        assert!(!sessions(&e).contains(&pair("x1", "x3")));
        let (detail, _, _) = wan_lookup(e, "198.51.100.130");
        assert!(
            detail.contains("198.51.100.128/25")
                && detail.contains("via 203.0.113.2 on Ethernet1/2"),
            "{detail}"
        );
    }
}

#[test]
fn a_device_whose_bgp_routes_change_takes_no_final_lowering_of_the_held_base() {
    // The session x1 to x2 sends the routes of x2 to n1 and x3. The layer
    // changes no OSPF input.
    let layers = [Layer::parse("session-down bgp x1 default 192.0.2.2").unwrap()];
    let (_, on) = on_held_base(&layers, &BTreeMap::new());
    assert_eq!(on.reused.parsed, names(&["n1", "x1", "x2", "x3"]));
    assert_eq!(on.reused.ospf, 1);
    assert_eq!(on.reused.bgp, 0);
    assert!(on.reused.lowered.is_empty(), "{:?}", on.reused);
}

/// The parts of the input of the last BGP calculation of `scenario` that
/// differ from the snapshot.
fn bgp_input_differences(scenario: &Estate) -> Vec<String> {
    let snapshot = assemble(inputs());
    let (a, b) = (
        snapshot.bgp_routing.as_ref().expect("a BGP calculation"),
        scenario.bgp_routing.as_ref().expect("a BGP calculation"),
    );
    let mut out = Vec::new();
    if a.input.processes != b.input.processes {
        out.push("processes".to_string());
    }
    if a.input.sessions != b.input.sessions {
        out.push("sessions".to_string());
    }
    if a.input.seeds != b.input.seeds {
        out.push("seeds".to_string());
    }
    if a.input.igp_routes != b.input.igp_routes {
        out.push("igp routes".to_string());
    }
    if a.input.observed != b.input.observed {
        out.push("observed".to_string());
    }
    for k in a.igp.keys().chain(b.igp.keys()) {
        if a.igp.get(k) != b.igp.get(k) {
            out.push(format!(
                "igp {k:?}: {:#?} / {:#?}",
                a.igp.get(k),
                b.igp.get(k)
            ));
        }
    }
    out
}

#[test]
fn a_layer_that_changes_no_bgp_input_takes_the_bgp_result_of_the_held_base() {
    // The cost of the layer is the cost of the config.
    let layers = [Layer::parse("ospf-cost x2:TenGigE0/0/0/0 10").unwrap()];
    let (full, reused) =
        delta::held_scenario(inputs(), &BTreeMap::new(), &BTreeMap::new(), &layers)
            .expect("the scenario builds");
    let reused = reused.expect("the twin of the snapshot builds");
    assert!(
        reused.bgp > 0,
        "{reused:?}\n{:#?}",
        bgp_input_differences(&full)
    );
}

/// The inputs with the port channel `port-channel1` of n1 in place of
/// Ethernet1/1, with Ethernet1/1 as its one member.
fn lag_inputs() -> Vec<Input> {
    let n1 = fixture("n1-config.txt").replacen(
        "interface Ethernet1/1\n",
        "interface port-channel1\n",
        1,
    ) + "interface Ethernet1/1\n  no switchport\n  channel-group 1\n  no shutdown\n";
    let mut out = inputs_with(&n1, &fixture("x1-config.txt"));
    for i in &mut out {
        if let Input::Nxos { collected, .. } = i {
            for r in &mut collected.routes {
                if r.interface.as_deref() == Some("Ethernet1/1") {
                    r.interface = Some("port-channel1".into());
                }
            }
        }
    }
    out
}

#[test]
fn a_link_down_on_the_one_member_of_the_port_channel_of_an_ebgp_session_takes_the_session_down() {
    let base = assemble(lag_inputs());
    assert!(
        sessions(&base).contains(&pair("n1", "x1")),
        "{:?}",
        sessions(&base)
    );
    let layers = [Layer::parse("link-down n1:Ethernet1/1").unwrap()];
    let (s, reused) =
        delta::held_scenario(lag_inputs(), &BTreeMap::new(), &BTreeMap::new(), &layers)
            .expect("the scenario builds");
    // The port channel and its far end on x1 are down.
    assert_eq!(sessions(&s), [pair("x1", "x2"), pair("x1", "x3")]);
    assert_eq!(installed(&s, "n1"), ["198.51.100.128/25"]);
    let reused = reused.expect("the twin of the snapshot builds");
    assert_eq!(reused.bgp, 0, "{reused:?}");
    assert!(!reused.lowered.contains("n1"), "{reused:?}");
    assert!(!reused.lowered.contains("x1"), "{reused:?}");
}

#[test]
fn a_changed_rib_needs_its_own_prepared_generation_even_when_forwarding_is_identical() {
    let none = BTreeMap::new();
    let twin = assemble(inputs()).builder.build().expect("the twin builds");
    let base = estate::assemble_base(inputs(), &none, &twin).unwrap();
    let mut changed = inputs();
    for i in &mut changed {
        if let Input::Iosxr { name, sections, .. } = i
            && name == "x2"
        {
            sections.get_mut("rib").unwrap().0.push(b'\n');
        }
    }
    let layers = [Layer::parse("link-down n1:Ethernet1/3").unwrap()];
    let hashes = BTreeMap::new();
    // A trailing newline leaves the routes intact, but the observation
    // bytes no longer belong to the immutable generation.
    let rejected =
        estate::assemble_scenario_on(&base, &twin, changed.clone(), &none, &hashes, &layers)
            .err()
            .expect("a different input cannot use the held base");
    assert_eq!(
        rejected.to_string(),
        "the base or twin is of another snapshot"
    );

    // Rebuilding the changed observation must not disturb the old pin.
    let next = assemble(changed.clone()).builder.build().unwrap();
    let next_base = estate::assemble_base(changed.clone(), &none, &next).unwrap();
    for (generation, held, data) in [(&next_base, &next, changed), (&base, &twin, inputs())] {
        let on =
            estate::assemble_scenario_on(generation, held, data.clone(), &none, &hashes, &layers)
                .unwrap();
        let full = estate::assemble_scenario(data, &none, &hashes, &layers).unwrap();
        delta::same(&full, &on, held);
        assert_eq!(on.reused.parsed, names(&["n1", "x1", "x2", "x3"]));
        assert_eq!(on.reused.summaries, names(&["x1", "x2", "x3"]));
    }
}

#[test]
fn withdrawal_with_an_unobserved_second_peer_keeps_the_prefix_unknown() {
    withdrawal_distinguishes_a_complete_empty_peer_from_a_known_backup();
    let n1 = format!(
        "{}  neighbor 203.0.113.3\n    remote-as 64498\n    address-family ipv4 unicast\n",
        fixture("n1-config.txt")
    );
    let withdraw = "external-route withdraw n1 default 203.0.113.2 198.51.100.128/25";
    let (_, devices) = two_external_peers(&n1);
    let inputs = || devices.clone();
    let result = scenario_of(inputs(), &BTreeMap::new(), &[withdraw]).unwrap();
    let (detail, files, kind) = wan_lookup(result, "198.51.100.130");
    assert_eq!(kind, rsim_core::VerdictKind::Unknown);
    let outside = scenario_of(inputs(), &BTreeMap::new(), &[withdraw]).unwrap();
    let (other, _, kind) = wan_lookup(outside, "203.0.113.135");
    assert_eq!(kind, rsim_core::VerdictKind::Drop);
    assert!(other.contains("203.0.113.128/26"), "{other}");
    assert!(
        detail.contains("alternatives not collected") && detail.contains("203.0.113.3"),
        "{detail}"
    );
    assert!(files.contains(&format!("layer 1: {withdraw}")), "{files:?}");
}

fn withdrawal_distinguishes_a_complete_empty_peer_from_a_known_backup() {
    let n1 = format!(
        "{}  neighbor 203.0.113.3\n    remote-as 64498\n    address-family ipv4 unicast\n",
        fixture("n1-config.txt")
    );
    let withdraw = "external-route withdraw n1 default 203.0.113.2 198.51.100.128/25";
    let (_, devices) = two_external_peers(&n1);
    for backup in [false, true] {
        let sections = n1_section(|v| {
            let other = if backup {
                backup_offer(v, "198.51.100.128/25", false)
            } else {
                serde_json::json!({"answer":{}})
            };
            v["default"]["203.0.113.3"] = serde_json::json!({"received-routes":other});
        });
        let result = scenario_of(devices.clone(), &sections, &[withdraw]).unwrap();
        let (detail, _, kind) = wan_lookup(result, "198.51.100.130");
        if !backup {
            assert_eq!(kind, rsim_core::VerdictKind::Drop);
        }
        let restored = scenario_of(devices.clone(), &sections, &[]).unwrap();
        let (primary, _, _) = wan_lookup(restored, "198.51.100.130");
        assert!(primary.contains("via 203.0.113.2"), "{primary}");
        let expected = if backup {
            "via 203.0.113.3"
        } else {
            "no route"
        };
        assert!(detail.contains(expected), "{detail}");
    }
}

#[test]
fn removing_a_prepend_cannot_reinterpret_an_old_peer_table() {
    let n1 = fixture("n1-config.txt")
        .replace(
            "router bgp 64501",
            "route-map TO-X1 permit 10\n  set as-path prepend 64501\nrouter bgp 64501",
        )
        .replace(
            "  neighbor 203.0.113.2",
            "      route-map TO-X1 out\n  neighbor 203.0.113.2",
        );
    let inputs = || inputs_with(&n1, &fixture("x1-config.txt"));
    let mut tables = x1_tables();
    let Section::Fresh(bytes, _) = tables
        .get_mut("x1")
        .unwrap()
        .get_mut(rsim_ingest::bgp_routes::ROUTES)
        .unwrap()
    else {
        unreachable!()
    };
    *bytes = std::str::from_utf8(bytes)
        .unwrap()
        .replace("64501 64499", "64501 64501 64499")
        .into_bytes();
    let original = assemble_with(inputs(), &tables);
    assert!(
        !original.bgp_routing.as_ref().unwrap().input.seeds[0]
            .path
            .as_path_known
    );
    let twin = original.builder.build().unwrap();
    let base = estate::assemble_base(inputs(), &tables, &twin).unwrap();
    let layers = [Layer::Source(SourcePatch::ReplaceSection {
        device: "n1".into(),
        section: "config".into(),
        base_blob_hash: "base".into(),
        text: fixture("n1-config.txt"),
    })];
    let hashes = BTreeMap::from([(("n1".to_string(), "config".to_string()), "base".to_string())]);
    let full = estate::assemble_scenario(inputs(), &tables, &hashes, &layers).unwrap();
    let held =
        estate::assemble_scenario_on(&base, &twin, inputs(), &tables, &hashes, &layers).unwrap();
    delta::same(&full, &held, &twin);
    for e in [&full, &held] {
        let path = &e.bgp_routing.as_ref().unwrap().input.seeds[0].path;
        assert!(!path.as_path_known, "reconstructed {}", path.as_path);
    }
}

#[test]
fn an_unresolved_static_cannot_hide_ebgp_from_ospf_redistribution() {
    let x1 = fixture("x1-config.txt").replace(
        " area 0\n  interface Loopback0\n",
        " redistribute bgp 64502\n area 0\n  interface Loopback0\n",
    );
    let x1 = format!(
        "{x1}\nrouter static\n address-family ipv4 unicast\n  203.0.113.64/26 192.0.2.254 1\n  203.0.113.64/26 198.51.100.6 250\n !\n!\n"
    );
    let e = assemble(inputs_with(&fixture("n1-config.txt"), &x1));
    let b = e.bgp_routing.as_ref().unwrap();
    let local = ("x1".to_string(), "default".to_string());
    let remote = ("x2".to_string(), "default".to_string());
    let p: rsim_core::Prefix = "203.0.113.64/26".parse().unwrap();
    let distances: BTreeSet<_> = b.igp[&local]
        .cands
        .iter()
        .filter(|c| c.prefix == p && c.route.kind == RouteKind::Static)
        .map(|c| c.distance)
        .collect();
    assert_eq!(distances, BTreeSet::from([1, 250]));
    assert_eq!(b.igp[&local].plain[&p].kind, RouteKind::Static);
    assert_eq!(
        b.installed.get(&local).and_then(|i| i.routes.get(&p)),
        Some(&false)
    );
    assert!(b.igp[&remote].ospf_types.contains_key(&p));
}

#[test]
fn loss_of_an_outside_update_source_with_a_connected_peer_withdraws_its_routes() {
    let n1 = fixture("n1-config.txt")
        .replace(
            "router bgp 64501",
            "interface loopback50\n  ip address 192.0.2.50/32\n  no shutdown\nrouter bgp 64501",
        )
        .replace(
            "    description isp",
            "    description isp\n    update-source loopback50",
        );
    let inputs = || inputs_with(&n1, &fixture("x1-config.txt"));
    assert_eq!(assemble(inputs()).bgp_routing.unwrap().input.seeds.len(), 1);
    let s = scenario_of(inputs(), &BTreeMap::new(), &["link-down n1:loopback50"]).unwrap();
    let b = s.bgp_routing.as_ref().unwrap();
    assert!(b.input.seeds.is_empty(), "{:?}", b.input.seeds);
    let (detail, _) = lookup(s, "x3", "TenGigE0/0/0/0", "198.51.100.130");
    assert!(detail.contains("no route"), "{detail}");
}

#[test]
fn a_consequential_prefix_limit_is_visible_in_bgp_coverage() {
    let n1 = fixture("n1-config.txt").replace(
        "      route-map FROM-ISP in",
        "      route-map FROM-ISP in\n      maximum-prefix 1",
    );
    let e = assemble(inputs_with(&n1, &fixture("x1-config.txt")));
    let b = e.bgp_routing.unwrap();
    assert!(
        b.gaps
            .values()
            .flatten()
            .any(|g| g.contains("maximum-prefix")),
        "{:?}",
        b.gaps
    );
    use rsim_ingest::{nxos, route_tables::RouteTables};
    let doc = nxos::read_text(n1.as_bytes());
    let table = nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc)));
    let config = nxos::read(&doc, &table).bgp_routing;
    let line = n1
        .lines()
        .position(|l| l.trim() == "maximum-prefix 1")
        .unwrap() as u32
        + 1;
    let affected = config
        .gaps
        .iter()
        .filter(|g| g.text.contains("maximum-prefix"))
        .collect::<Vec<_>>();
    assert_eq!(affected.len(), 1);
    let gap = affected[0];
    assert_eq!(gap.vrf, "default");
    assert_eq!(gap.text, "maximum-prefix 1");
    assert_eq!(
        n1.lines()
            .take(line as usize)
            .filter_map(|s| s.trim().strip_prefix("neighbor "))
            .last(),
        Some("203.0.113.2")
    );
    assert_eq!(
        gap.families,
        BTreeSet::from([rsim_routing::bgp::Family::Ipv4Unicast])
    );
    assert!(
        gap.spans
            .iter()
            .any(|s| s.first_line == line && s.last_line == line),
        "{gap:?}"
    );
    assert!(
        b.input
            .sessions
            .iter()
            .any(|s| s.a.device == "n1" && s.b.device == "x1")
    );
}

#[test]
fn nxos_imported_losing_paths_cannot_expose_a_covering_default() {
    use rsim_routing::bgp::{RouteKey, RouteState};
    let switch = |name: &str, config: String| Input::Nxos {
        name: name.into(),
        file: format!("{name}/config"),
        collected: Collected {
            routes: {
                let links: &[(&str, &str)] = match name {
                    "n1" => &[
                        ("192.0.2.0/30", "Ethernet1/1"),
                        ("203.0.113.0/30", "Ethernet1/2"),
                        ("192.0.2.4/30", "Ethernet1/3"),
                    ],
                    "n2" => &[
                        ("192.0.2.0/30", "Ethernet1/1"),
                        ("198.51.100.128/25", "Null0"),
                    ],
                    _ => &[
                        ("192.0.2.4/30", "Ethernet1/1"),
                        ("198.51.100.128/25", "Null0"),
                    ],
                };
                links
                    .iter()
                    .copied()
                    .chain(
                        config
                            .contains("ip route 0.0.0.0/0 Null0")
                            .then_some(("0.0.0.0/0", "Null0")),
                    )
                    .enumerate()
                    .map(|(i, (net, iface))| RouteRow {
                        vrf: "default".into(),
                        prefix: net.into(),
                        protocol: if iface == "Null0" { "static" } else { "direct" }.into(),
                        selected: true,
                        next_hop: None,
                        interface: Some(iface.into()),
                        kind: None,
                        active: None,
                        span: row_span(name, "routes", "b1", i as u64),
                        distance: None,
                        metric: None,
                    })
                    .collect()
            },
            ..Default::default()
        },
        config: config.into_bytes(),
        sections: BTreeMap::new(),
    };
    let origin = |name: &str, index: u8| {
        switch(
            name,
            format!(
                "hostname {name}
feature bgp
interface Ethernet1/1
  no switchport
  ip address 192.0.2.{index}/30
  no shutdown
ip route 198.51.100.128/25 Null0
router bgp 6500{index}
  router-id 192.0.2.{index}
  address-family ipv4 unicast
    network 198.51.100.128/25
  neighbor 192.0.2.{}
    remote-as 64501
    address-family ipv4 unicast
",
                index - 1
            ),
        )
    };
    let tables = n1_section(|v| {
        let rows = received_rows(v);
        rows.retain(|r| r["ipprefix"] == "198.51.100.128/25");
        rows[0]["TABLE_path"]["ROW_path"][0]["best"] = serde_json::json!("false");
        v["default"]["203.0.113.2"]["routes"]["answer"] = serde_json::json!({});
    });
    let prefix = "198.51.100.128/25".parse().unwrap();
    for default in ["", "ip route 0.0.0.0/0 Null0\n"] {
        // Reducing a path with preference 200 cannot beat 300, but can change the winner at 150.
        for (aware, prefer) in [
            ("graceful-shutdown aware", 300),
            ("no graceful-shutdown aware", 300),
            ("graceful-shutdown aware", 150),
        ] {
            let a = switch(
                "n1",
                format!(
                    "hostname n1
feature bgp
interface Ethernet1/1
  no switchport
  ip address 192.0.2.1/30
  no shutdown
interface Ethernet1/2
  no switchport
  ip address 203.0.113.1/30
  no shutdown
interface Ethernet1/3
  no switchport
  ip address 192.0.2.5/30
  no shutdown
{default}route-map W deny 10
route-map B deny 10
route-map C deny 10
route-map STOP deny 10
router bgp 64501
  router-id 192.0.2.11
  {aware}
  address-family ipv4 unicast
  neighbor 203.0.113.2
    remote-as 64499
    address-family ipv4 unicast
      route-map W in
      route-map STOP out
  neighbor 192.0.2.2
    remote-as 65002
    address-family ipv4 unicast
      route-map B in
      route-map STOP out
  neighbor 192.0.2.6
    remote-as 65006
    address-family ipv4 unicast
      route-map C in
      route-map STOP out
"
                ),
            );
            // Start with no accepted path so the base guard can establish
            // absence. Add all three imports together in the scenario.
            let layer = snippet(
                "n1",
                &format!(
                    "route-map W permit 5
  set local-preference {prefer}
route-map B permit 5
  set local-preference 200
  set community 65535:0 additive
route-map C permit 5
  set local-preference 100
"
                ),
            );
            let e = assemble_scenario(
                vec![a, origin("n2", 2), origin("n3", 6)],
                &tables,
                &BTreeMap::new(),
                &[layer],
            )
            .unwrap();
            let b = e.bgp_routing.as_ref().unwrap();
            assert_eq!(b.input.sessions.len(), 2, "{:?}", b.gaps);
            assert!(b.input.observed.is_empty());
            let r = b.result.as_deref().unwrap().as_ref().unwrap();
            let state = r
                .routes
                .route("n1", "default", &RouteKey::unicast(prefix))
                .unwrap();
            if prefer == 300 {
                assert!(
                    matches!(&*state,RouteState::Selected(s) if s.best.next_hop==Some(ip("203.0.113.2"))),
                    "{state:?}"
                );
                let twin = e.builder.build().unwrap();
                let h = Header::request(ip("192.0.2.2"), ip("198.51.100.155"), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(22);
                let a = Executor::new(&twin)
                    .run(
                        &Query::path(&twin, &h)
                            .with_ingress("n1", "Ethernet1/1")
                            .without_reply(),
                    )
                    .unwrap();
                assert_eq!(a.branch_count(), 1);
                let b = a.branches().next().unwrap();
                let step = b
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "n1/route")
                    .unwrap();
                assert!(
                    step.reason.detail.contains("198.51.100.128/25")
                        && step
                            .reason
                            .detail
                            .contains("via 203.0.113.2 on Ethernet1/2"),
                    "{step:?}"
                );
                assert!(
                    matches!(b.verdict,rsim_core::Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::IncompleteTable&&r.detail.contains("203.0.113.2")),
                    "{b:?}"
                );
            } else {
                assert!(
                    matches!(&*state,RouteState::Unknown(u) if u.to_string().contains("graceful shutdown")),
                    "{state:?}"
                );
                assert!(
                    b.installed[&("n1".into(), "default".into())]
                        .unknown
                        .contains(&prefix)
                );
                let twin = e.builder.build().unwrap();
                let packet = |dst: &str| {
                    let h = Header::request(ip("192.0.2.2"), ip(dst), PROTO_TCP)
                        .with_src_port(40000)
                        .with_dst_port(22);
                    let q = Query::path(&twin, &h)
                        .with_ingress("n1", "Ethernet1/1")
                        .without_reply();
                    Executor::new(&twin).run(&q).unwrap()
                };
                let control = packet("198.51.100.20");
                let path = control.branches().next().unwrap();
                let route = path
                    .steps
                    .iter()
                    .find(|s| s.function.to_string() == "n1/route")
                    .unwrap();
                assert_eq!(
                    route.reason.detail.contains("0.0.0.0/0"),
                    !default.is_empty(),
                    "{:?}",
                    route.reason
                );
                let answer = packet("198.51.100.155");
                assert!(answer.branches().next().is_some());
                for branch in answer.branches() {
                    assert_eq!(branch.verdict.kind(), rsim_core::VerdictKind::Unknown);
                    let step = branch
                        .steps
                        .iter()
                        .find(|s| s.function.to_string() == "n1/route")
                        .unwrap();
                    let reason = &step.reason.detail;
                    assert!(
                        reason.contains("198.51.100.128/25")
                            && reason.contains("graceful shutdown"),
                        "{reason}"
                    );
                }
            }
        }
    }
}

#[test]
fn multihop_transport_needs_current_evidence() {
    let n1 = fixture("n1-config.txt").replace(
        "    description isp",
        "    description isp\n    ebgp-multihop 5",
    );
    let inputs = || inputs_with(&n1, &fixture("x1-config.txt"));
    let mut sections = n1_tables(&[]);
    let answer = serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_neighbor":{"ROW_neighbor":[{"neighbor-id":"203.0.113.2","remoteas":"64499","state":"Established"},{"neighbor-id":"198.51.100.2","remoteas":"64502","state":"Established"}]}}]}});
    sections.get_mut("n1").unwrap().insert(
        rsim_ingest::bgp::SESSIONS.into(),
        Section::Fresh(answer.to_string().into_bytes(), "n1/bgp_sessions".into()),
    );
    let has_gap = |e: &Estate| gaps(e).iter().any(|g| g.contains("ebgp-multihop"));
    assert!(has_gap(&assemble(inputs())));
    let observed = assemble_with(inputs(), &sections);
    assert!(!has_gap(&observed), "{:?}", gaps(&observed));
    assert!(installed(&observed, "n1").contains(&"198.51.100.128/25".to_string()));
    let changed = scenario_of(inputs(), &sections, &["link-down n1:Ethernet1/1"]).unwrap();
    assert!(has_gap(&changed));
}

#[test]
fn a_truncated_backup_table_cannot_expose_a_covering_default() {
    let n1 = format!(
        "{}  neighbor 203.0.113.3\n    remote-as 64498\n    address-family ipv4 unicast\n",
        fixture("n1-config.txt").replace("feature bgp", "feature bgp\nip route 0.0.0.0/0 Null0")
    );
    let withdraw = "external-route withdraw n1 default 203.0.113.2 198.51.100.128/25";
    let (_, devices) = two_external_peers(&n1);
    for partial in [true, false] {
        let sections = n1_section(|v| {
            v["default"]["203.0.113.3"]["received-routes"] =
                backup_offer(v, "198.51.100.128/25", partial);
        });
        let run = || scenario_of(devices.clone(), &sections, &[withdraw]).unwrap();
        let (detail, files, kind) = wan_lookup(run(), "198.51.100.130");
        if partial {
            assert_eq!(kind, rsim_core::VerdictKind::Unknown);
            assert!(
                detail.contains("alternatives not collected") && detail.contains("203.0.113.3"),
                "{detail}"
            );
            assert!(files.contains(&format!("layer 1: {withdraw}")), "{files:?}");
        } else {
            assert!(detail.contains("via 203.0.113.3"), "{detail}");
        }
        let (other, _, kind) = wan_lookup(run(), "192.0.2.130");
        assert_eq!(kind, rsim_core::VerdictKind::Drop);
        assert!(other.contains("0.0.0.0/0"), "{other}");
    }
}

#[test]
fn permitting_an_unseen_prefix_after_an_empty_accepted_table_is_scoped() {
    let n1 = format!(
        "{}  neighbor 203.0.113.3\n    remote-as 64498\n    address-family ipv4 unicast\n      route-map BACKUP in\n",
        fixture("n1-config.txt").replace(
            "router bgp 64501",
            "ip prefix-list EXTRA seq 5 permit 192.0.2.128/25\nroute-map BACKUP deny 10\n  match ip address prefix-list EXTRA\nrouter bgp 64501"
        )
    );
    let (n1, devices) = two_external_peers(&n1);
    let inputs = || devices.clone();
    let layers = [Layer::Source(SourcePatch::ReplaceSection {
        device: "n1".into(),
        section: "config".into(),
        base_blob_hash: "original".into(),
        text: n1.replace("BACKUP deny", "BACKUP permit"),
    })];
    let hashes = BTreeMap::from([(
        ("n1".to_string(), "config".to_string()),
        "original".to_string(),
    )]);
    for received in [None, Some(false), Some(true)] {
        let sections = n1_section(|v| {
            let read = match received {
                None => serde_json::json!({"failed":"not available"}),
                Some(false) => serde_json::json!({"answer":{}}),
                Some(true) => backup_offer(v, "192.0.2.128/25", false),
            };
            v["default"]["203.0.113.3"] =
                serde_json::json!({"received-routes":read,"routes":{"answer":{}}});
        });
        let original = assemble_with(inputs(), &sections);
        assert!(
            original
                .bgp_routing
                .as_ref()
                .unwrap()
                .input
                .seeds
                .iter()
                .all(|s| s.neighbor.to_string() != "203.0.113.3"
                    || (received == Some(true) && s.received))
        );
        let twin = original.builder.build().unwrap();
        let base = estate::assemble_base(inputs(), &sections, &twin).unwrap();
        let full = estate::assemble_scenario(inputs(), &sections, &hashes, &layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, inputs(), &sections, &hashes, &layers)
                .unwrap();
        delta::same(&full, &held, &twin);
        for estate in [full, held] {
            let (detail, _, _) = wan_lookup(estate, "192.0.2.130");
            if received == Some(true) {
                assert!(detail.contains("via 203.0.113.3"), "{detail}");
            } else if received == Some(false) {
                assert!(detail.contains("no route"), "{detail}");
            } else {
                assert!(
                    detail.contains("alternatives not collected") && detail.contains("203.0.113.3"),
                    "{detail}"
                );
            }
        }
        let other = estate::assemble_scenario(inputs(), &sections, &hashes, &layers).unwrap();
        let (detail, _, _) = wan_lookup(other, "198.51.100.130");
        assert!(detail.contains("via 203.0.113.2"), "{detail}");
    }
}

#[test]
fn an_unobserved_backup_cannot_expose_an_installed_default_after_withdrawal() {
    let n1 = format!(
        "{}  neighbor 203.0.113.3\n    remote-as 64498\n    address-family ipv4 unicast\n",
        fixture("n1-config.txt").replace("feature bgp", "feature bgp\nip route 0.0.0.0/0 Null0")
    );
    let (_, devices) = two_external_peers(&n1);
    let inputs = || devices.clone();
    let layers = [
        Layer::parse("external-route withdraw n1 default 203.0.113.2 198.51.100.128/25").unwrap(),
    ];
    for empty in [true, false] {
        let sections = n1_section(|v| {
            if empty {
                v["default"]["203.0.113.3"] = serde_json::json!({"received-routes":{"answer":{}}});
            }
        });
        let orig = assemble_with(inputs(), &sections);
        let (detail, _, _) = wan_lookup(assemble_with(inputs(), &sections), "198.51.100.130");
        assert!(detail.contains("via 203.0.113.2"), "{detail}");
        let twin = orig.builder.build().unwrap();
        let base = estate::assemble_base(inputs(), &sections, &twin).unwrap();
        let full =
            estate::assemble_scenario(inputs(), &sections, &BTreeMap::new(), &layers).unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &twin,
            inputs(),
            &sections,
            &BTreeMap::new(),
            &layers,
        )
        .unwrap();
        delta::same(&full, &held, &twin);
        for e in [full, held] {
            let (detail, _, kind) = wan_lookup(e, "198.51.100.130");
            assert_eq!(
                kind,
                if empty {
                    rsim_core::VerdictKind::Drop
                } else {
                    rsim_core::VerdictKind::Unknown
                }
            );
            if empty {
                assert!(
                    detail.contains("0.0.0.0/0") && !detail.contains("mismatch"),
                    "{detail}"
                );
            } else {
                assert!(
                    detail.contains("alternatives not collected") && detail.contains("203.0.113.3"),
                    "{detail}"
                );
            }
        }
    }
}

#[test]
fn losing_an_internal_session_checks_the_other_border_peer() {
    let n1 = fixture("n1-config.txt").replace("  match ip address prefix-list ISP-OK\n", "");
    let layers = [Layer::parse("session-down bgp n1 default 198.51.100.2").unwrap()];
    for (sections, expected) in [
        (BTreeMap::new(), "alternatives not collected"),
        (n1_tables(&[]), "no route"),
    ] {
        for build in [assemble_scenario, estate::assemble_scenario] {
            let result = build(
                inputs_with(&n1, &fixture("x1-config.txt")),
                &sections,
                &BTreeMap::new(),
                &layers,
            )
            .unwrap();
            let a = route_query(result, "n1", "Ethernet1/3", "192.0.2.70");
            assert_eq!(a.branch_count(), 1);
            let branch = a.branches().next().unwrap();
            let stop = branch.steps.last().unwrap();
            assert_eq!(stop.function.as_str(), "n1/route");
            let detail = &stop.reason.detail;
            assert!(detail.contains(expected), "{detail}");
            assert!(!detail.contains("via 198.51.100.2"), "{detail}");
            if sections.is_empty() {
                assert!(
                    matches!(branch.verdict, rsim_core::Verdict::Unknown(r) if r.code == rsim_core::ReasonCode::NotCollected),
                    "{:?}",
                    stop.reason
                );
                assert_eq!(stop.reason.code, rsim_core::ReasonCode::NotCollected);
                assert!(detail.ends_with("alternatives not collected: neighbor 203.0.113.2 at n1 default for 192.0.2.64/27"), "{detail}");
                assert!(stop.provenance.iter().any(|span| span.file.as_ref()
                    == "layer 1: session-down bgp n1 default 198.51.100.2"));
            } else {
                assert!(
                    matches!(branch.verdict, rsim_core::Verdict::Drop(r) if r.code == rsim_core::ReasonCode::NoRoute),
                    "{branch:?}"
                );
            }
        }
    }
}

#[test]
fn loss_of_a_reflected_route_checks_an_external_backup_at_another_client() {
    let layers = [Layer::parse("session-down bgp x1 default 192.0.2.2").unwrap()];
    for build in [assemble_scenario, estate::assemble_scenario] {
        let mut devices = inputs();
        for device in &mut devices {
            if let Input::Iosxr {
                name,
                config,
                sections,
                ..
            } = device
                && name == "x3"
            {
                *config = fixture("x3-config.txt")
                    .replace("route-policy PASS", "interface TenGigE0/0/0/1\n ipv4 address 203.0.113.9 255.255.255.252\n!\nroute-policy PASS")
                    .replace(" neighbor 192.0.2.1", " neighbor 203.0.113.10\n  remote-as 64498\n  address-family ipv4 unicast\n   route-policy PASS in\n   route-policy PASS out\n  !\n !\n neighbor 192.0.2.1")
                    .into_bytes();
                let rib = fixture("x3-rib.txt")
                    + "\nC    203.0.113.8/30 is directly connected, 1d00h, TenGigE0/0/0/1\nL    203.0.113.9/32 is directly connected, 1d00h, TenGigE0/0/0/1\n";
                sections.insert("rib".into(), (rib.into_bytes(), "x3/rib".into()));
            }
        }
        let result = build(devices, &BTreeMap::new(), &BTreeMap::new(), &layers).unwrap();
        let (detail, _) = lookup(result, "x1", "TenGigE0/0/0/0", "192.0.2.70");
        assert!(
            detail.contains("alternatives not collected") && detail.contains("203.0.113.10"),
            "{detail}"
        );
    }
}

#[test]
fn accepted_backup_survives_an_empty_received_table_until_import_changes() {
    let primary = "203.0.113.2";
    let backup = "203.0.113.3";
    let config = format!(
        "{}  neighbor {backup}\n    remote-as 64498\n    address-family ipv4 unicast\n      route-map BACKUP in\n",
        fixture("n1-config.txt")
            .replace("203.0.113.1/30", "203.0.113.1/29")
            .replace(
                "router bgp 64501",
                "route-map BACKUP permit 10\nrouter bgp 64501"
            )
    );
    let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
    if let Input::Nxos { collected, .. } = &mut devices[0] {
        for r in &mut collected.routes {
            if r.prefix == "203.0.113.0/30" {
                r.prefix = "203.0.113.0/29".into();
            }
        }
    }
    let tables = n1_section(|v| {
        let mut accepted = v["default"][primary]["routes"].clone();
        let path = &mut accepted["answer"]["TABLE_vrf"]["ROW_vrf"][0]["TABLE_afi"]["ROW_afi"][0]["TABLE_safi"]
            ["ROW_safi"][0]["TABLE_prefix"]["ROW_prefix"][0]["TABLE_path"]["ROW_path"][0];
        path["ipnexthop"] = backup.into();
        path["best"] = "false".into();
        path["aspath"] = "64498".into();
        v["default"][backup] =
            serde_json::json!({"routes":accepted,"received-routes":{"answer":{}}});
    });
    let withdraw =
        Layer::parse("external-route withdraw n1 default 203.0.113.2 198.51.100.128/25").unwrap();
    let hashes = BTreeMap::from([(("n1".into(), "config".into()), "original".into())]);
    let edit = Layer::Source(SourcePatch::ReplaceSection {
        device: "n1".into(),
        section: "config".into(),
        base_blob_hash: "original".into(),
        text: config.replace(
            "BACKUP permit 10",
            "BACKUP permit 10\n  set local-preference 180",
        ),
    });
    for (layers, expected) in [
        (vec![withdraw.clone()], "via 203.0.113.3"),
        (vec![edit, withdraw], "alternatives not collected"),
    ] {
        let result = assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
        let (detail, _) = lookup(result, "n1", "Ethernet1/3", "198.51.100.130");
        assert!(detail.contains(expected), "{detail}");
    }
}

#[test]
fn an_accepted_route_does_not_cover_new_permissions_or_unrelated_policy_edits() {
    let n1 = fixture("n1-config.txt");
    let inputs = || inputs_with(&n1, &fixture("x1-config.txt"));
    let sections = n1_section(|v| {
        v["default"]["203.0.113.2"]["received-routes"] =
            serde_json::json!({"failed":"not available"});
    });
    let hashes = BTreeMap::from([(
        ("n1".to_string(), "config".to_string()),
        "original".to_string(),
    )]);
    for relevant in [true, false] {
        let list = if relevant { "ISP-OK" } else { "OTHER" };
        let updated = n1.replace(
            "route-map FROM-ISP permit",
            &format!(
                "ip prefix-list {list} seq 10 permit 192.0.2.128/25\nroute-map FROM-ISP permit"
            ),
        );
        let layers = [Layer::Source(SourcePatch::ReplaceSection {
            device: "n1".into(),
            section: "config".into(),
            base_blob_hash: "original".into(),
            text: updated,
        })];
        let result = estate::assemble_scenario(inputs(), &sections, &hashes, &layers).unwrap();
        let dst = if relevant {
            "192.0.2.130"
        } else {
            "198.51.100.130"
        };
        let (detail, _) = lookup(result, "n1", "Ethernet1/3", dst);
        let expected = if relevant {
            "alternatives not collected"
        } else {
            "via 203.0.113.2"
        };
        assert!(detail.contains(expected), "{relevant} {detail}");
    }
}

#[test]
fn import_ranges_reach_aggregates_and_ospf_only_routers() {
    let sections = n1_section(|v| {
        v["default"]["203.0.113.2"]["received-routes"] =
            serde_json::json!({"failed":"unavailable"});
    });
    let hashes = BTreeMap::from([(("n1".into(), "config".into()), "original".into())]);
    for (aggregate, redistribute) in [(true, false), (false, true), (true, true)] {
        let mut n1 = fixture("n1-config.txt");
        if aggregate {
            n1 = n1.replace(
                "    network 203.0.113.64/26",
                "    network 203.0.113.64/26\n    aggregate-address 10.0.0.0/8",
            );
        }
        let mut x1 = fixture("x1-config.txt")
            .split(" neighbor 192.0.2.3")
            .next()
            .unwrap()
            .to_owned();
        x1.push_str("!\nend\n");
        if redistribute {
            x1 = x1.replace(
                " area 0\n  interface Loopback0",
                " redistribute bgp 64502\n area 0\n  interface Loopback0",
            );
        }
        let mut devices = inputs_with(&n1, &x1);
        for device in &mut devices {
            if let Input::Iosxr {
                name,
                config,
                sections,
                ..
            } = device
                && name == "x3"
            {
                let base = fixture("x3-config.txt");
                *config = format!("{}end\n", base.split_once("router bgp").unwrap().0).into_bytes();
                let rib = fixture("x3-rib.txt")
                    .lines()
                    .filter(|l| !l.starts_with("B "))
                    .collect::<Vec<_>>()
                    .join("\n");
                sections.insert("rib".into(), (rib.into_bytes(), "x3/rib".into()));
            }
        }
        let layers = [Layer::Source(SourcePatch::ReplaceSection {
            device: "n1".into(),
            section: "config".into(),
            base_blob_hash: "original".into(),
            text: n1.replace(
                "route-map FROM-ISP permit",
                "ip prefix-list ISP-OK seq 10 permit 10.1.0.0/16 le 32\nroute-map FROM-ISP permit",
            ),
        })];
        let e = assemble_scenario(devices, &sections, &hashes, &layers).unwrap();
        let twin = e.builder.build().unwrap();
        for (router, port, address, affected) in [
            ("n1", "Ethernet1/3", "10.2.0.1", aggregate),
            ("x1", "TenGigE0/0/0/0", "10.2.0.1", aggregate),
            ("x3", "TenGigE0/0/0/0", "10.1.0.1", redistribute),
            (
                "x3",
                "TenGigE0/0/0/0",
                "10.2.0.1",
                redistribute && aggregate,
            ),
            ("x3", "TenGigE0/0/0/0", "192.0.2.1", false),
        ] {
            let header = Header::request(ip("198.51.100.200"), ip(address), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(22);
            let query = Query::path(&twin, &header)
                .with_ingress(router, port)
                .without_reply();
            let answer = Executor::new(&twin).run(&query).unwrap();
            assert_eq!(answer.branch_count(), 1);
            let step = answer
                .branches()
                .flat_map(|b| b.steps)
                .find(|s| s.function.to_string() == format!("{router}/route"))
                .unwrap();
            let detail = &step.reason.detail;
            assert_eq!(
                detail.contains("alternatives not collected"),
                affected,
                "{router} {address} {aggregate} {redistribute} {detail}"
            );
            if !affected {
                if address == "192.0.2.1" {
                    assert!(
                        detail.contains("via 198.51.100.9 on TenGigE0/0/0/0"),
                        "{detail}"
                    );
                } else {
                    assert!(detail.contains("no route"), "{router} {address} {detail}");
                }
            }
            if affected {
                assert!(detail.contains("203.0.113.2"), "{detail}");
                assert!(
                    step.provenance.iter().any(|s| s.file.contains("layer 1")),
                    "{:?}",
                    step.provenance
                );
            }
        }
    }
}

#[test]
fn broad_import_changes_cover_unseen_destinations_without_enumerating_hosts() {
    let n1=format!(
        "{}  neighbor 203.0.113.3\n    remote-as 64498\n    address-family ipv4 unicast\n      route-map BACKUP in\n",
        fixture("n1-config.txt").replace(
            "router bgp 64501",
            "ip prefix-list MORE seq 5 permit 10.0.0.0/8 le 32\nroute-map BACKUP deny 10\n  match ip address prefix-list MORE\nrouter bgp 64501"
        )
    );
    let (n1, devices) = two_external_peers(&n1);
    let inputs = || devices.clone();
    let sections = n1_section(|v| {
        v["default"]["203.0.113.3"] =
            serde_json::json!({"received-routes":{"failed":"unavailable"},"routes":{"answer":{}}});
    });
    let hashes = BTreeMap::from([(
        ("n1".to_string(), "config".to_string()),
        "original".to_string(),
    )]);
    for unrestricted in [false, true] {
        let mut text = n1.replace("BACKUP deny", "BACKUP permit");
        if unrestricted {
            text = text.replace("  match ip address prefix-list MORE\n", "");
        }
        let layers = [Layer::Source(SourcePatch::ReplaceSection {
            device: "n1".into(),
            section: "config".into(),
            base_blob_hash: "original".into(),
            text,
        })];
        let run = || estate::assemble_scenario(inputs(), &sections, &hashes, &layers).unwrap();
        let full = run();
        let twin = assemble_with(inputs(), &sections).builder.build().unwrap();
        let base = estate::assemble_base(inputs(), &sections, &twin).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, inputs(), &sections, &hashes, &layers)
                .unwrap();
        delta::same(&full, &held, &twin);
        for estate in [full, held] {
            let (detail, files, _) = wan_lookup(estate, "10.1.2.3");
            assert!(
                detail.contains("203.0.113.3") && detail.contains("not collected"),
                "{detail}"
            );
            assert!(files.iter().any(|f| f.contains("layer 1")), "{files:?}");
        }
        for (addr, inside) in [
            ("9.255.255.255", false),
            ("10.0.0.1", true),
            ("10.255.255.254", true),
            ("11.0.0.1", false),
        ] {
            let (detail, files, kind) = wan_lookup(run(), addr);
            if unrestricted || inside {
                assert_eq!(kind, rsim_core::VerdictKind::Unknown);
                assert!(
                    detail.contains("203.0.113.3") && detail.contains("not collected"),
                    "{addr} {detail}"
                );
                assert!(files.iter().any(|s| s.starts_with("layer 1:")), "{files:?}");
            } else {
                assert!(detail.contains("no route"), "{addr} {detail}");
            }
        }
        if !unrestricted {
            let (detail, _, _) = wan_lookup(run(), "198.51.100.130");
            assert!(detail.contains("via 203.0.113.2"), "{detail}");
        }
    }
}

#[test]
fn a_blank_nxos_metric_is_absent_but_an_omitted_column_is_unread() {
    crate::cases::check!(
        a_blank_nxos_metric_is_absent_but_an_omitted_column_is_unread_case,
        unread_scalars_in_a_received_row_are_not_protocol_defaults,
    );
}

fn a_blank_nxos_metric_is_absent_but_an_omitted_column_is_unread_case() {
    for blank in [false, true] {
        let sections = n1_section(|v| {
            let row = received_rows(v)[0]["TABLE_path"]["ROW_path"][0]
                .as_object_mut()
                .unwrap();
            row.remove("metric");
            if blank {
                row.insert("metric".into(), "".into());
            }
        });
        let estate = assemble_with(inputs(), &sections);
        let seed = estate
            .bgp_routing
            .as_ref()
            .unwrap()
            .input
            .seeds
            .iter()
            .find(|s| s.device == "n1" && s.key.prefix.to_string() == "192.0.2.128/25")
            .unwrap();
        assert_eq!(seed.path.med, None);
        assert_eq!(seed.path.scalars().med.resolved(), blank);
    }
}

fn unread_scalars_in_a_received_row_are_not_protocol_defaults() {
    for field in ["metric", "origin", "localpref"] {
        let sections = n1_section(|v| {
            received_rows(v)[0]["TABLE_path"]["ROW_path"][0][field] = "unread".into();
        });
        let e = assemble_with(inputs(), &sections);
        let input = &e.bgp_routing.as_ref().unwrap().input;
        let path = |prefix: &str| {
            &input
                .seeds
                .iter()
                .find(|s| s.device == "n1" && s.key.prefix.to_string() == prefix)
                .unwrap()
                .path
        };
        let fields = path("192.0.2.128/25").scalars();
        assert_eq!(fields.med.resolved(), field != "metric", "{field}");
        assert_eq!(fields.origin.resolved(), field != "origin", "{field}");
        assert_eq!(
            fields.local_pref.resolved(),
            field != "localpref",
            "{field}"
        );
        assert!(path("198.51.100.128/25").scalars().resolved());
    }
}

#[test]
fn a_reconstructed_path_depends_on_complete_peer_rows_and_keeps_their_source() {
    for incomplete in [true, false] {
        let mut tables = x1_tables();
        let Section::Fresh(bytes, _) = tables
            .get_mut("x1")
            .unwrap()
            .get_mut(rsim_ingest::bgp_routes::ROUTES)
            .unwrap()
        else {
            unreachable!()
        };
        if incomplete {
            *bytes = std::str::from_utf8(bytes)
                .unwrap()
                .replace("203.0.113.64/26", "203.0.113.64/99")
                .into_bytes();
        }
        let base = assemble_with(inputs(), &tables);
        let seed = &base.bgp_routing.as_ref().unwrap().input.seeds[0];
        let path = &seed.path;
        assert_eq!(path.as_path_known, !incomplete, "{path:?}");
        if !incomplete {
            assert_eq!(path.as_path.to_string(), "64499");
            assert!(
                path.spans
                    .iter()
                    .any(|s| s.file.as_ref() == "x1/bgp_routes"),
                "{:?}",
                path.spans
            );
            assert!(path.spans.iter().any(|s| s.file.starts_with("n1/")));
        }
    }
}

#[test]
fn unchanged_inference_keeps_its_witness_and_downstream_lookup_on_a_held_build() {
    let layers = [Layer::parse("link-down n1:Ethernet1/3").unwrap()];
    let (fresh, held) = on_held_base(&layers, &BTreeMap::new());
    let control = lookup(
        assemble_with(inputs(), &x1_tables()),
        "x3",
        "TenGigE0/0/0/0",
        "198.51.100.130",
    );
    assert!(control.0.contains("via"), "{control:?}");
    for e in [fresh, held] {
        let seed = &e.bgp_routing.as_ref().unwrap().input.seeds[0];
        assert!(seed.path.as_path_known);
        assert_eq!(seed.path.as_path.to_string(), "64499");
        assert!(
            seed.path
                .spans
                .iter()
                .any(|s| s.file.as_ref() == "x1/bgp_routes")
        );
        assert_eq!(
            lookup(e, "x3", "TenGigE0/0/0/0", "198.51.100.130").0,
            control.0
        );
    }
}

#[test]
fn only_a_resolved_static_contributes_its_tag_to_bgp_redistribution() {
    let prefix: rsim_core::Prefix = "198.51.100.96/28".parse().unwrap();
    for (primary, expected) in [("192.0.2.254", 42), ("198.51.100.1", 7)] {
        let config=fixture("x1-config.txt").replace(
            " bgp router-id 192.0.2.1\n address-family ipv4 unicast\n",
            " bgp router-id 192.0.2.1\n address-family ipv4 unicast\n  redistribute static route-policy TAGGED\n"
        );
        let config = format!(
            "route-policy TAGGED\n  if tag eq 42 then\n    set med 123\n    pass\n  else\n    drop\n  endif\nend-policy\n!\nrouter static\n address-family ipv4 unicast\n  {prefix} {primary} 1 tag 7\n  {prefix} 198.51.100.6 250 tag 42\n !\n!\n{config}"
        );
        let e = assemble(inputs_with(&fixture("n1-config.txt"), &config));
        let b = e.bgp_routing.as_ref().unwrap();
        let route = b
            .input
            .igp_routes
            .iter()
            .find(|r| r.device == "x1" && r.prefix == prefix)
            .unwrap_or_else(|| panic!("{:?}", b.gaps));
        assert_eq!(
            route.tag,
            Some(expected),
            "{route:?} {:?}",
            b.igp[&("x1".into(), "default".into())]
                .cands
                .iter()
                .filter(|c| c.prefix == prefix)
                .collect::<Vec<_>>()
        );
        let result = b.result.as_deref().unwrap().as_ref().unwrap();
        let key = rsim_routing::bgp::RouteKey::unicast(prefix);
        let got = result.routes.route("x1", "default", &key);
        if expected == 42 {
            assert!(
                matches!(got.as_deref(),Some(rsim_routing::bgp::RouteState::Selected(s)) if s.best.med==Some(123)),
                "{got:?}"
            );
        } else {
            assert!(got.is_none(), "{got:?}");
        }
    }
}

#[test]
fn redistribution_tracks_new_gateways_ties_and_withdrawals_on_a_held_estate() {
    use rsim_routing::bgp::OspfRouteType;
    let p: rsim_core::Prefix = "203.0.113.64/26".parse().unwrap();
    let local = ("x1".to_string(), "default".to_string());
    let remote = ("x2".to_string(), "default".to_string());
    let config = fixture("x1-config.txt").replace(
        " area 0\n  interface Loopback0\n",
        " redistribute bgp 64502\n area 0\n  interface Loopback0\n",
    );
    let hashes = BTreeMap::from([(("x1".into(), "config".into()), "base".into())]);
    for (candidate, down, distance, export) in [
        ("192.0.2.254 1", false, 250, true),
        ("198.51.100.1 1", false, 1, false),
        ("", false, 250, true),
        ("", true, 250, false),
        ("198.51.100.1 20", false, 20, false),
        ("198.51.100.1 21", false, 21, true),
    ] {
        let primary = if candidate.is_empty() {
            String::new()
        } else {
            format!("  {p} {candidate}\n")
        };
        let text = format!(
            "{config}\nrouter static\n address-family ipv4 unicast\n{primary}  {p} 198.51.100.6 250\n !\n!\n"
        );
        let mut layers = vec![Layer::Source(SourcePatch::ReplaceSection {
            device: "x1".into(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text,
        })];
        if down {
            layers.push(Layer::parse("session-down bgp x1 default 198.51.100.1").unwrap());
        }
        let (full, held) = on_held_base(&layers, &hashes);
        for e in [full, held] {
            let b = e.bgp_routing.as_ref().unwrap();
            assert_eq!(
                b.igp[&local].plain_sources[&p].distance, distance,
                "{candidate}"
            );
            let best = b
                .installed
                .get(&local)
                .and_then(|i| i.routes.get(&p))
                .copied();
            assert_eq!(best, export.then_some(false), "{candidate} {down}");
            let ext = b.igp[&remote].ospf_types.get(&p);
            if export {
                assert!(
                    matches!(ext, Some(Ok((_, OspfRouteType::External2)))),
                    "{candidate} {ext:?}"
                );
            } else {
                assert!(ext.is_none(), "{candidate} {down} {ext:?}");
            }
            let (detail, _) = lookup(e, "x1", "TenGigE0/0/0/2", "203.0.113.70");
            assert!(
                detail.contains(if down { "198.51.100.6" } else { "198.51.100.1" }),
                "{candidate} {down} {detail}"
            );
        }
    }
}

#[test]
fn a_repeated_outer_state_is_reported_without_claiming_inner_oscillation() {
    use rsim_routing::bgp::{ConvergenceKind, Reason, RouteKey, RouteState};
    let x1 = fixture("x1-config.txt").replace(
        " area 0\n  interface Loopback0\n",
        " redistribute bgp 64502\n area 0\n  interface Loopback0\n",
    );
    let x2 = fixture("x2-config.txt").replace(
        "  network 203.0.113.128/26\n",
        "  network 203.0.113.128/26\n  redistribute ospf CORE match external\n",
    );
    let mut hashes = BTreeMap::new();
    let layers = [("x1", x1), ("x2", x2)].map(|(device, text)| {
        hashes.insert(
            (device.to_string(), "config".to_string()),
            "base".to_string(),
        );
        Layer::Source(SourcePatch::ReplaceSection {
            device: device.into(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text,
        })
    });
    let (fresh, held) = on_held_base(&layers, &hashes);
    for e in [fresh, held] {
        let b = e.bgp_routing.as_ref().unwrap();
        let r = b.result.as_deref().unwrap().as_ref().unwrap();
        let prefix = "203.0.113.64/26".parse().unwrap();
        let key = RouteKey::unicast(prefix);
        assert!(r.affected.contains(&key), "{:?}", e.notes.get("estate"));
        assert_eq!(r.worst, ConvergenceKind::Unknown);
        let state = r.routes.route("x1", "default", &key);
        assert!(
            matches!(state.as_deref(),Some(RouteState::Unknown(u)) if u.reason==Reason::ConvergenceNotDetermined),
            "{state:?}"
        );
        let report = rsim_ingest::control::convergence(b);
        assert!(
            report
                .iter()
                .any(|g| g.scope == "bgp group of 203.0.113.64/26"
                    && g.state == "unknown"
                    && g.detail.contains("a cycle of")),
            "{report:?}"
        );
        assert!(!report.iter().any(|g| g.state == "no convergence"));
        assert!(
            !r.affected
                .contains(&RouteKey::unicast("192.0.2.64/27".parse().unwrap()))
        );
        let (detail, _) = lookup(e, "x1", "TenGigE0/0/0/2", "203.0.113.70");
        assert!(detail.contains("cycle of"), "{detail}");
    }
}

#[test]
fn xr_original_med_controls_the_downstream_winner_after_nested_apply() {
    use rsim_routing::bgp::{RouteKey, RouteState};
    let prefix = "203.0.113.128/26".parse().unwrap();
    let x1 = fixture("x1-config.txt")
        .replace("\nroute-policy FROM-N1\n", "\nroute-policy ORIGINAL\n  if med eq 42 then\n    drop\n  endif\n  set med 42\n  pass\nend-policy\n!\nroute-policy FROM-N1\n")
        .replace("    set local-preference 200", "    set med 42\n    apply ORIGINAL\n    set local-preference 200");
    let hashes = BTreeMap::from([
        (("x1".into(), "config".into()), "base".into()),
        (("n1".into(), "config".into()), "base".into()),
    ]);
    for (med, winner, hop) in [
        (7, "198.51.100.1", "198.51.100.1"),
        (42, "192.0.2.2", "198.51.100.6"),
    ] {
        let n1 = fixture("n1-config.txt")
            .replace(
                "router bgp 64501",
                &format!("route-map TO-X1 permit 10\n  set metric {med}\nrouter bgp 64501"),
            )
            .replace(
                "    description x1\n    address-family ipv4 unicast",
                "    description x1\n    address-family ipv4 unicast\n      route-map TO-X1 out",
            );
        let layers = [("x1", x1.clone()), ("n1", n1)].map(|(device, text)| {
            Layer::Source(SourcePatch::ReplaceSection {
                device: device.into(),
                section: "config".into(),
                base_blob_hash: "base".into(),
                text,
            })
        });
        let (fresh, held) = on_held_base(&layers, &hashes);
        for e in [fresh, held] {
            let b = e.bgp_routing.as_ref().unwrap();
            let r = b.result.as_deref().unwrap().as_ref().unwrap();
            let route = r
                .routes
                .route("x1", "default", &RouteKey::unicast(prefix))
                .unwrap_or_else(|| {
                    panic!(
                        "missing MED {med} gaps {:?}, sessions {:?}, notes {:?} {:?}",
                        b.gaps,
                        sessions(&e),
                        e.notes.get("estate"),
                        r.routes.route("x2", "default", &RouteKey::unicast(prefix))
                    )
                });
            let RouteState::Selected(sel) = &*route else {
                panic!("{route:?} {:?}", b.gaps)
            };
            assert_eq!(sel.best.peer.address, Some(ip(winner)), "MED {med} {sel:?}");
            if med == 7 {
                assert_eq!(sel.best.med, Some(42));
                assert_eq!(sel.best.local_pref, Some(200));
            }
            let (step, _) = lookup(e, "x1", "TenGigE0/0/0/2", "203.0.113.130");
            assert!(step.contains(hop), "{step}");
        }
    }
}

#[test]
fn one_established_family_cannot_revive_an_idle_ipv4_session() {
    use rsim_ingest::bgp::{SESSIONS, SESSIONS_IPV6};
    use rsim_routing::bgp::Family;
    for ipv4_up in [false, true] {
        let mut sections = x2_idle();
        let table = sections.get_mut("x2").unwrap();
        let Section::Fresh(bytes, _) = &table[SESSIONS] else {
            unreachable!()
        };
        let idle = String::from_utf8(bytes.clone()).unwrap();
        let up = idle.replace("never    Idle", "00:12:34    1");
        for (section, established) in [(SESSIONS, ipv4_up), (SESSIONS_IPV6, !ipv4_up)] {
            let text = if established { &up } else { &idle };
            table.insert(
                section.into(),
                Section::Fresh(text.as_bytes().to_vec(), format!("x2/{section}")),
            );
        }
        let e = assemble_with(inputs(), &sections);
        let b = e.bgp_routing.as_ref().unwrap();
        assert_eq!(
            installed(&e, "n1").contains(&"192.0.2.64/27".to_string()),
            ipv4_up,
            "{ipv4_up} {:?}",
            b.notes
        );
        for (d, a) in [("x1", "192.0.2.2"), ("x2", "192.0.2.1")] {
            let p = b.input.processes.iter().find(|p| p.device == d).unwrap();
            let n = &p.neighbors[&ip(a)];
            assert!(!n.shutdown);
            assert!(n.activated.contains(&Family::Ipv4Unicast));
            assert_eq!(
                p.families(n).unwrap().contains(&Family::Ipv4Unicast),
                ipv4_up
            );
        }
    }
}

#[test]
fn loss_of_a_duplicate_source_in_another_vrf_keeps_the_outside_session() {
    let n1=fixture("n1-config.txt")
        .replace("router bgp 64501","vrf context BLUE\ninterface loopback50\n  ip address 192.0.2.50/32\n  no shutdown\ninterface loopback51\n  vrf member BLUE\n  ip address 192.0.2.50/32\n  no shutdown\nrouter bgp 64501")
        .replace("    description isp","    description isp\n    update-source loopback50");
    for (port, alive) in [("loopback51", true), ("loopback50", false)] {
        let s = scenario_of(
            inputs_with(&n1, &fixture("x1-config.txt")),
            &BTreeMap::new(),
            &[&format!("link-down n1:{port}")],
        )
        .unwrap();
        let b = s.bgp_routing.as_ref().unwrap();
        assert_eq!(
            b.input
                .seeds
                .iter()
                .any(|seed| seed.neighbor == ip("203.0.113.2")),
            alive
        );
        let (step, _) = lookup(s, "x3", "TenGigE0/0/0/0", "198.51.100.130");
        assert_eq!(step.contains("no route"), !alive, "{step}");
    }
}

#[test]
fn an_outside_peer_added_without_transport_cannot_inherit_an_established_session() {
    let text = format!(
        "{}  neighbor 192.0.2.245\n    remote-as 64509\n    address-family ipv4 unicast\n",
        fixture("n1-config.txt")
    );
    let layer = Layer::Source(SourcePatch::ReplaceSection {
        device: "n1".into(),
        section: "config".into(),
        base_blob_hash: "base".into(),
        text,
    });
    let hashes = BTreeMap::from([(("n1".into(), "config".into()), "base".into())]);
    let (fresh, held) = on_held_base(&[layer], &hashes);
    for e in [fresh, held] {
        let session = e
            .control
            .sessions
            .iter()
            .find(|s| s.device == "n1" && s.peer == ip("192.0.2.245"))
            .unwrap();
        assert_eq!(
            session.state,
            rsim_ingest::control::SessionState::Down,
            "{session:?}"
        );
        assert!(session.cause.contains("no route"), "{session:?}");
        assert!(
            !gaps(&e).iter().any(|g| g.contains("192.0.2.245")),
            "{:?}",
            gaps(&e)
        );
        let b = e.bgp_routing.as_ref().unwrap();
        assert!(!b.input.seeds.iter().any(|s| s.neighbor == session.peer));
        assert!(
            b.input
                .seeds
                .iter()
                .any(|s| s.neighbor == ip("203.0.113.2"))
        );
    }
}

#[test]
fn a_second_permitted_prefix_does_not_bypass_a_maximum_prefix_gap() {
    let n1 = fixture("n1-config.txt").replace(
        "      route-map FROM-ISP in",
        "      route-map FROM-ISP in\n      maximum-prefix 1",
    );
    let s = scenario_of(
        inputs_with(&n1, &fixture("x1-config.txt")),
        &BTreeMap::new(),
        &["external-route inject n1 default 203.0.113.2 198.51.100.192/26 as-path 64499,64511"],
    )
    .unwrap();
    let b = s.bgp_routing.as_ref().unwrap();
    assert!(
        b.gaps
            .values()
            .flatten()
            .any(|g| g.contains("maximum-prefix"))
    );
    let t = s.builder.build().unwrap();
    for (device, ingress) in [
        ("n1", "Ethernet1/3"),
        ("x1", "TenGigE0/0/0/2"),
        ("x2", "TenGigE0/0/0/0"),
        ("x3", "TenGigE0/0/0/0"),
    ] {
        for dst in ["198.51.100.130", "198.51.100.200"] {
            let h = Header::request(ip("203.0.113.70"), ip(dst), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let q = Query::path(&t, &h)
                .with_ingress(device, ingress)
                .without_reply();
            let answer = Executor::new(&t).run(&q).unwrap();
            assert_eq!(answer.branch_count(), 1);
            let branch = answer.branches().next().unwrap();
            let detail = branch
                .steps
                .iter()
                .find(|step| step.function.to_string() == format!("{device}/route"))
                .unwrap()
                .reason
                .detail
                .clone();
            assert!(detail.contains("maximum-prefix"), "{device} {dst} {detail}");
        }
    }
    // A definite operator shutdown and an explicit warning-only policy
    // separate a withdrawn session from an unresolved enforcement timer.
    let warning = n1.replace("maximum-prefix 1", "maximum-prefix 1 warning-only");
    let offers =
        n1_section(|v| received_rows(v).retain(|row| row["ipprefix"] == "198.51.100.128/25"));
    for down in [false, true] {
        let mut offers = offers.clone();
        if down {
            offers = n1_section(|v| {
                let rows = received_rows(v);
                rows.retain(|row| row["ipprefix"] == "198.51.100.128/25");
                let mut second = rows[0].clone();
                second["ipprefix"] = serde_json::json!("198.51.100.192/26");
                rows.push(second);
            });
        }
        let state = if down {
            use rsim_ingest::scenario::SourcePatch;
            let shut = n1.replace(
                "    remote-as 64499\n",
                "    remote-as 64499\n    shutdown\n",
            );
            assert_ne!(shut, n1);
            let hashes = BTreeMap::from([(("n1".into(), "config".into()), "original".into())]);
            let edit = Layer::Source(SourcePatch::ReplaceSection {
                device: "n1".into(),
                section: "config".into(),
                base_blob_hash: "original".into(),
                text: shut,
            });
            estate::assemble_scenario(
                inputs_with(&n1, &fixture("x1-config.txt")),
                &offers,
                &hashes,
                &[edit],
            )
            .unwrap()
        } else {
            scenario_of(inputs_with(&warning,&fixture("x1-config.txt")),&offers,&["external-route inject n1 default 203.0.113.2 198.51.100.192/26 as-path 64499,64511"]).unwrap()
        };
        assert!(
            !gaps(&state).iter().any(|g| g.contains("maximum-prefix")),
            "{down} {:?}",
            gaps(&state)
        );
        for device in ["n1", "x1", "x2", "x3"] {
            let prefixes = installed(&state, device);
            for prefix in ["198.51.100.128/25", "198.51.100.192/26"] {
                assert_eq!(
                    prefixes.iter().any(|p| p == prefix),
                    !down,
                    "{device} {down} {prefix} {prefixes:?}"
                );
            }
        }
    }
}

#[test]
fn a_selected_path_with_no_gateway_cannot_certify_the_installed_set() {
    let mut devices = inputs();
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    let mut extra = collected.routes.last().unwrap().clone();
    extra.span = row_span("n1", "routes", "b1", 90);
    extra.next_hop = None;
    extra.interface = Some("Ethernet1/3".into());
    collected.routes.push(extra);
    let selected = |c: &Collected| {
        rsim_ingest::nxos::bgp_config::collected(c)
            .into_iter()
            .find(|r| r.prefix.to_string() == "198.51.100.128/25")
            .unwrap()
    };
    let partial = selected(collected);
    assert!(!partial.next_hops_complete);
    assert_eq!(partial.next_hops, [ip("203.0.113.2")]);
    assert!(partial.spans.contains(&row_span("n1", "routes", "b1", 90)));
    let mut supplied = collected.clone();
    supplied.routes.last_mut().unwrap().next_hop = Some("203.0.113.2".into());
    let recovered = selected(&supplied);
    assert!(recovered.next_hops_complete);
    assert_eq!(recovered.next_hops, partial.next_hops);
    let e = assemble(devices);
    let b = e.bgp_routing.as_ref().unwrap();
    let p = "198.51.100.128/25".parse().unwrap();
    let observation = b
        .input
        .observed
        .iter()
        .find(|o| o.device == "n1" && o.vrf == "default" && o.key.prefix == p);
    assert!(
        observation.is_none_or(|o| o.next_hops.is_empty()),
        "{observation:?}"
    );
    let status = row(&e, "n1", "198.51.100.128/25");
    assert_ne!(status.0, Category::Seeded, "{status:?}");
    assert_eq!(status.0, Category::NotComputed, "{status:?}");
    assert!(
        status.1.contains("path attributes not collected")
            && status
                .1
                .contains("communities of the path at n1 to 198.51.100.2"),
        "{status:?}"
    );
    let complete = assemble(inputs());
    assert_eq!(
        row(&complete, "n1", "198.51.100.128/25").0,
        Category::Seeded
    );
    assert!(
        complete
            .bgp_routing
            .as_ref()
            .unwrap()
            .input
            .seeds
            .iter()
            .any(|s| s.key.prefix == p && s.path.next_hop == Some(ip("203.0.113.2")))
    );
}

#[test]
fn third_party_gateway_reaches_the_internal_neighbor_instead_of_the_external_reflector() {
    let edge = fixture("n1-config.txt")
        .replace("    remote-as 64499\n", "    remote-as 64501\n")
        .replace("      route-map FROM-ISP in\n", "");
    let mut devices = inputs_with(&edge, &fixture("x1-config.txt"));
    let prefix = "198.51.100.128/25";
    n1_route_via(&mut devices, prefix, "198.51.100.2", "Ethernet1/1");
    let tables = n1_section(|v| {
        for row in received_rows(v) {
            for path in row["TABLE_path"]["ROW_path"].as_array_mut().unwrap() {
                path["ipnexthop"] = serde_json::json!("198.51.100.2");
            }
        }
    });
    for (resolved, linked) in [(false, false), (true, false), (true, true)] {
        let mut devices = devices.clone();
        if resolved {
            let Input::Nxos {
                collected,
                sections,
                ..
            } = &mut devices[0]
            else {
                unreachable!()
            };
            collected
                .neighbours
                .push(rsim_ingest::collected::NeighbourRow {
                    interface: "Ethernet1/1".into(),
                    ip: "198.51.100.2".into(),
                    mac: Some("00:00:5e:00:53:22".into()),
                    state: None,
                    span: row_span("n1", "neighbours", "b2", 0),
                });
            if linked {
                collected.links.push(rsim_ingest::collected::LinkRow {
                    interface: "Ethernet1/1".into(),
                    mac: Some("00:00:5e:00:53:11".into()),
                    admin_up: None,
                    oper_state: None,
                    parent: None,
                    vlan: None,
                    span: row_span("n1", "links", "b3", 0),
                });
                sections.insert("lldp".into(), (br#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
                {"l_port_id":"Eth1/1","sys_name":"x1","chassis_id":"0000.5e00.5322","port_id":"TenGigE0/0/0/0"}]}}"#.to_vec(), "n1/lldp".into()));
                let Input::Iosxr { sections, .. } = &mut devices[1] else {
                    unreachable!()
                };
                sections.insert(
                    "interfaces".into(),
                    (
                        b"TenGigE0/0/0/0 is up, line protocol is up
  Hardware is TenGigE, address is 0000.5e00.5322 (bia 0000.5e00.5322)
  Internet address is 198.51.100.2/30
  MTU 1514 bytes, BW 10000000 Kbit (Max: 10000000 Kbit)

"
                        .to_vec(),
                        "x1/interfaces".into(),
                    ),
                );
                sections.insert(
                    "lldp".into(),
                    (
                        b"------------------------------------------------
Local Interface: TenGigE0/0/0/0
Chassis id: 0000.5e00.5311
Port id: Ethernet1/1
System Name: n1

Total entries displayed: 1
"
                        .to_vec(),
                        "x1/lldp".into(),
                    ),
                );
            }
        }
        let estate = assemble_with(devices, &tables);
        let observed = row(&estate, "n1", prefix);
        assert_eq!(observed.0, Category::Seeded);
        assert_eq!(observed.2, ["198.51.100.2@Ethernet1/1"]);
        let twin = estate.builder.build().unwrap();
        let header = Header::request(ip("203.0.113.70"), ip("198.51.100.130"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443);
        let query = Query::path(&twin, &header)
            .with_ingress("n1", "Ethernet1/3")
            .without_reply();
        let answer = Executor::new(&twin).run(&query).unwrap();
        assert_eq!(answer.branch_count(), 1);
        let branch = answer.branches().next().unwrap();
        let path: Vec<_> = branch.steps.iter().map(|s| s.function.as_str()).collect();
        if !resolved {
            assert!(
                matches!(branch.verdict, rsim_core::Verdict::Unknown(r) if r.code == rsim_core::ReasonCode::IncompleteTable && r.detail.contains("198.51.100.2"))
            );
            continue;
        }
        if !linked {
            assert!(
                matches!(branch.verdict, rsim_core::Verdict::Unknown(r) if r.code == rsim_core::ReasonCode::NoLink),
                "{:?}",
                branch.verdict
            );
            continue;
        }
        assert!(
            path.contains(&"x1/route") && path.contains(&"n1/out/Ethernet1/1"),
            "{path:?} {:?}",
            branch.verdict
        );
    }
}

#[test]
fn same_position_observation_survives_when_an_unrelated_session_changes() {
    use rsim_routing::bgp::{Convergence, Reason, RouteKey, RouteState};
    let prefix = "198.51.100.128/25";
    let key = RouteKey::unicast(prefix.parse().unwrap());
    // Each outside peer offers the same path. Only the snapshot selects .2.
    let config = fixture("n1-config.txt").replace("203.0.113.1/30", "203.0.113.1/29")
        + "  neighbor 203.0.113.5\n    remote-as 64499\n    address-family ipv4 unicast\n      route-map FROM-ISP in\n";
    let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    collected
        .routes
        .iter_mut()
        .find(|r| r.prefix == "203.0.113.0/30")
        .unwrap()
        .prefix = "203.0.113.0/29".into();
    let tables = n1_section(|v| {
        let mut copy = v.clone();
        let routes = received_rows(&mut copy);
        routes.retain(|r| r["ipprefix"] == prefix);
        routes[0]["TABLE_path"]["ROW_path"][0]["ipnexthop"] = "203.0.113.5".into();
        v["default"]["203.0.113.5"] = serde_json::json!({
            "received-routes": copy["default"]["203.0.113.2"]["received-routes"]
        });
    });
    let check = |e: &Estate, observed: bool| {
        let b = e.bgp_routing.as_ref().unwrap();
        let result = b.result.as_deref().unwrap().as_ref().unwrap();
        let group = result
            .groups
            .iter()
            .find(|g| g.keys.contains(&key))
            .unwrap();
        let route = result.routes.route("n1", "default", &key).unwrap();
        assert_eq!(
            b.input
                .seeds
                .iter()
                .filter(|s| s.device == "n1" && s.key == key)
                .map(|s| s.neighbor)
                .collect::<BTreeSet<_>>(),
            [ip("203.0.113.2"), ip("203.0.113.5")].into()
        );
        assert_eq!(
            b.input
                .observed
                .iter()
                .any(|o| o.device == "n1" && o.key == key),
            observed
        );
        if observed {
            assert!(
                matches!(&*route,RouteState::Selected(s) if s.best.next_hop == Some(ip("203.0.113.2"))),
                "{route:?} {group:?}"
            );
            assert!(group.used_observed);
            assert_eq!(row(e, "n1", prefix).0, Category::Seeded);
        } else {
            assert!(
                matches!(&*route,RouteState::Unknown(u) if u.reason == Reason::MultipleStableOutcomes),
                "{route:?} {group:?}"
            );
            let Convergence::MultipleStableOutcomes { outcomes } = &group.convergence else {
                panic!("{group:?}")
            };
            let hops = outcomes
                .iter()
                .map(|o| {
                    let (_, RouteState::Selected(s)) = o
                        .routes
                        .iter()
                        .find(|(at, _)| {
                            result.routes.device(**at).unwrap() == "n1"
                                && result.routes.key(**at).unwrap() == key
                        })
                        .unwrap()
                    else {
                        panic!("{o:?}")
                    };
                    s.best.next_hop.unwrap()
                })
                .collect::<BTreeSet<_>>();
            assert_eq!(hops, [ip("203.0.113.2"), ip("203.0.113.5")].into());
            assert!(!group.used_observed);
        }
    };
    let snapshot = assemble_with(devices.clone(), &tables);
    check(&snapshot, true);
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    let withdrawn = scenario_of(
        devices.clone(),
        &tables,
        &["session-down bgp n1 default 203.0.113.5"],
    )
    .unwrap();
    let b = withdrawn.bgp_routing.as_ref().unwrap();
    assert!(
        !b.input
            .observed
            .iter()
            .any(|o| o.device == "n1" && o.key == key)
    );
    assert!(
        !b.input
            .seeds
            .iter()
            .any(|seed| seed.neighbor == ip("203.0.113.5"))
    );
    for (layer, observed) in [
        ("ospf-cost x2:TenGigE0/0/0/0 10", true),
        ("session-down bgp x1 default 192.0.2.2", true),
    ] {
        let layers = [Layer::parse(layer).unwrap()];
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
        assert_eq!(full.bgp_coverage, held.bgp_coverage);
        for e in [full, held] {
            check(&e, observed);
            let t = e.builder.build().unwrap();
            let packet = |dst: &str| {
                let h = Header::request(ip("203.0.113.70"), ip(dst), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
                Executor::new(&t).run(&q).unwrap()
            };
            let answer = packet("198.51.100.130");
            assert_eq!(answer.branch_count(), 1);
            let branch = answer.branches().next().unwrap();
            let step = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "n1/route")
                .unwrap();
            if observed {
                assert!(
                    step.reason.detail.contains("via 203.0.113.2"),
                    "{:?}",
                    step.reason
                );
                assert!(
                    matches!(branch.verdict,rsim_core::Verdict::Unknown(r) if r.code == rsim_core::ReasonCode::IncompleteTable && r.detail.contains("203.0.113.2"))
                );
            } else {
                assert!(
                    step.reason.detail.contains("multiple stable outcomes"),
                    "{:?}",
                    step.reason
                );
                assert_eq!(branch.verdict.kind(), rsim_core::VerdictKind::Unknown);
            }
            assert!(answer.reply_of(0).is_none());
            assert_eq!(
                packet("203.0.113.129").verdict().unwrap().kind(),
                rsim_core::VerdictKind::Drop
            );
        }
    }
}

// A pre-policy table alone does not establish that the receiver checked
// the originator and cluster list. Neither summary carries those fields.
fn confirm_nxos_receipt(v: &mut serde_json::Value, peer: &str) {
    let table = &mut v["default"][peer];
    let mut accepted = table["received-routes"].clone();
    let prefixes = &mut accepted["answer"]["TABLE_vrf"]["ROW_vrf"][0]["TABLE_afi"]["ROW_afi"][0]["TABLE_safi"]
        ["ROW_safi"][0]["TABLE_prefix"]["ROW_prefix"];
    for row in prefixes.as_array_mut().unwrap() {
        row["TABLE_path"]["ROW_path"][0]["pathvalid"] = true.into();
    }
    table["routes"] = accepted;
}

#[test]
fn an_unconfirmed_backup_cannot_replace_the_withdrawn_path() {
    use rsim_routing::bgp::{RouteKey, RouteState};
    let prefix = "198.51.100.128/25";
    let config = fixture("n1-config.txt").replace("203.0.113.1/30", "203.0.113.1/29")
        + "  neighbor 203.0.113.5\n    remote-as 64501\n    address-family ipv4 unicast\n";
    let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    collected
        .routes
        .iter_mut()
        .find(|r| r.prefix == "203.0.113.0/30")
        .unwrap()
        .prefix = "203.0.113.0/29".into();
    let tables = n1_section(|v| {
        let mut copy = v.clone();
        let rows = received_rows(&mut copy);
        rows.retain(|r| r["ipprefix"] == prefix);
        let path = &mut rows[0]["TABLE_path"]["ROW_path"][0];
        path["ipnexthop"] = "198.51.100.2".into();
        path["aspath"] = "64498 64497".into();
        v["default"]["203.0.113.5"] = serde_json::json!({"received-routes": copy["default"]["203.0.113.2"]["received-routes"]});
    });
    let twin = assemble_with(devices.clone(), &tables)
        .builder
        .build()
        .unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    let layers = [
        Layer::parse("external-route withdraw n1 default 203.0.113.2 198.51.100.128/25").unwrap(),
    ];
    let full =
        estate::assemble_scenario(devices.clone(), &tables, &BTreeMap::new(), &layers).unwrap();
    let held =
        estate::assemble_scenario_on(&base, &twin, devices, &tables, &BTreeMap::new(), &layers)
            .unwrap();
    delta::same(&full, &held, &twin);
    for e in [full, held] {
        let result = e
            .bgp_routing
            .as_ref()
            .unwrap()
            .result
            .as_deref()
            .unwrap()
            .as_ref()
            .unwrap();
        let route =
            result
                .routes
                .route("n1", "default", &RouteKey::unicast(prefix.parse().unwrap()));
        assert!(
            matches!(route.as_deref(),Some(RouteState::Unknown(u)) if u.to_string().contains("reflection attributes")),
            "{route:?}"
        );
    }
}

#[test]
fn a_historical_contributor_needs_a_unique_matching_protocol_receipt() {
    use rsim_routing::bgp::{RouteKey, RouteState};
    let config = fixture("n1-config.txt")
        .replace("    remote-as 64499\n", "    remote-as 64501\n")
        .replace("      route-map FROM-ISP in\n", "")
        .replace(
            "    network 203.0.113.64/26",
            "    network 203.0.113.64/26\n    aggregate-address 192.0.2.128/25 as-set summary-only",
        );
    let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
    devices.truncate(1);
    let key = RouteKey::unicast("192.0.2.128/26".parse().unwrap());
    for variant in [
        "missing",
        "unreported",
        "changed-hop",
        "changed-path",
        "duplicate",
        "accepted",
    ] {
        let tables = n1_section(|v| {
            let rows = received_rows(v);
            rows[0]["ipprefix"] = "192.0.2.128/26".into();
            rows[0]["TABLE_path"]["ROW_path"][0]["aspath"] = "(64503) 64499 {64496,}".into();
            if variant == "missing" {
                v["default"]["203.0.113.2"]
                    .as_object_mut()
                    .unwrap()
                    .remove("routes");
                return;
            }
            confirm_nxos_receipt(v, "203.0.113.2");
            let accepted = &mut v["default"]["203.0.113.2"]["routes"]["answer"]["TABLE_vrf"]["ROW_vrf"]
                [0]["TABLE_afi"]["ROW_afi"][0]["TABLE_safi"]["ROW_safi"][0]["TABLE_prefix"]["ROW_prefix"];
            let paths = accepted[0]["TABLE_path"]["ROW_path"]
                .as_array_mut()
                .unwrap();
            match variant {
                "unreported" => {
                    paths[0].as_object_mut().unwrap().remove("pathvalid");
                }
                "changed-hop" => paths[0]["ipnexthop"] = "203.0.113.6".into(),
                "changed-path" => paths[0]["aspath"] = "(64503) 64499 [64496,]".into(),
                "duplicate" => paths.push(paths[0].clone()),
                _ => {}
            }
        });
        let e = assemble_with(devices.clone(), &tables);
        let b = e.bgp_routing.as_ref().unwrap();
        let seed = b
            .input
            .seeds
            .iter()
            .find(|s| s.device == "n1" && s.key == key)
            .unwrap();
        assert!(seed.received);
        assert!(!seed.path.reflection().resolved() && !seed.path.as_path_known);
        let result = b.result.as_deref().unwrap().as_ref().unwrap();
        let route = result.routes.route("n1", "default", &key);
        if variant == "accepted" {
            assert!(
                matches!(route.as_deref(),Some(RouteState::Selected(s)) if !s.best.reflection().resolved() && !s.best.as_path_known),
                "{variant} {route:?}"
            );
            assert_eq!(seed.path.spans.len(), 2);
            assert_ne!(seed.path.spans[0], seed.path.spans[1]);
        } else {
            assert!(
                matches!(route.as_deref(),Some(RouteState::Unknown(u)) if u.to_string().contains("reflection attributes")),
                "{variant} {route:?}"
            );
            assert_eq!(seed.path.spans.len(), 1);
        }
    }
}

fn delivered_reply(answer: &Answer, device: &str, source: &str, destination: &str) {
    use rsim_core::{Destination, FieldValue, Verdict};
    let reply = answer.reply_of(0).unwrap();
    assert_eq!(reply.branch_count(), 1);
    let b = reply.branches().next().unwrap();
    assert!(
        matches!(b.verdict,Verdict::Deliver(Destination::Device(id)) if id.as_str()==device),
        "{:?}",
        b.verdict
    );
    let fields = b.packets.witness().unwrap().current;
    assert_eq!(
        (fields.src_ip, fields.dst_ip),
        (
            FieldValue::Known(ip(source)),
            FieldValue::Known(ip(destination))
        )
    );
    assert_eq!(
        (fields.protocol, fields.src_port, fields.dst_port),
        (
            FieldValue::Known(PROTO_TCP),
            FieldValue::Known(443),
            FieldValue::Known(40000)
        )
    );
}

#[test]
fn withdrawal_checks_hidden_backup_isolation_and_reply_in_both_builds() {
    use rsim_core::{ReasonCode, VerdictKind};
    use rsim_ingest::collected::{LinkRow, NeighbourRow};
    use rsim_routing::bgp::{RouteKey, RouteState};
    #[derive(Debug, Clone, Copy)]
    enum Backup {
        Missing,
        Empty,
        Present,
    }

    // An outside reflector knows a second path through x1. The target is a
    // loopback of x1 that x1 does not announce to n1.
    let prefix = "198.51.100.128/25";
    let key = RouteKey::unicast(prefix.parse().unwrap());
    let config = fixture("n1-config.txt").replace("203.0.113.1/30", "203.0.113.1/29")
        + "  neighbor 203.0.113.5\n    remote-as 64501\n    address-family ipv4 unicast\n";
    let x1 = fixture("x1-config.txt").replacen(
        "interface Loopback0",
        "interface Loopback1\n ipv4 address 198.51.100.130 255.255.255.255\n!\ninterface Loopback0",
        1,
    );
    let mut devices = inputs_with(&config, &x1);
    let Input::Nxos {
        collected,
        sections,
        ..
    } = &mut devices[0]
    else {
        unreachable!()
    };
    collected
        .routes
        .iter_mut()
        .find(|r| r.prefix == "203.0.113.0/30")
        .unwrap()
        .prefix = "203.0.113.0/29".into();
    collected.neighbours.push(NeighbourRow {
        interface: "Ethernet1/1".into(),
        ip: "198.51.100.2".into(),
        mac: Some("00:00:5e:00:53:22".into()),
        state: None,
        span: row_span("n1", "neighbours", "b2", 0),
    });
    for i in 1..=3 {
        collected.links.push(LinkRow {
            interface: format!("Ethernet1/{i}").into(),
            mac: Some(format!("00:00:5e:00:53:1{i}").into()),
            admin_up: None,
            oper_state: None,
            parent: None,
            vlan: None,
            span: row_span("n1", "links", "b3", i),
        });
    }
    sections.insert("lldp".into(),(br#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[
        {"l_port_id":"Eth1/1","sys_name":"x1","chassis_id":"0000.5e00.5322","port_id":"TenGigE0/0/0/0"}]}}"#.to_vec(),"n1/lldp".into()));
    let Input::Iosxr { sections, .. } = &mut devices[1] else {
        unreachable!()
    };
    sections
        .get_mut("rib")
        .unwrap()
        .0
        .extend_from_slice(b"\nL    198.51.100.130/32 is directly connected, 1d00h, Loopback1\n");
    for (name, data) in [
        (
            "interfaces",
            "TenGigE0/0/0/0 is up, line protocol is up
  Hardware is TenGigE, address is 0000.5e00.5322 (bia 0000.5e00.5322)
  Internet address is 198.51.100.2/30
  MTU 1514 bytes, BW 10000000 Kbit (Max: 10000000 Kbit)

TenGigE0/0/0/1 is up, line protocol is up
  Hardware is TenGigE, address is 0000.5e00.5323 (bia 0000.5e00.5323)
  Internet address is 198.51.100.5/30
  MTU 1514 bytes, BW 10000000 Kbit (Max: 10000000 Kbit)

TenGigE0/0/0/2 is up, line protocol is up
  Hardware is TenGigE, address is 0000.5e00.5324 (bia 0000.5e00.5324)
  Internet address is 198.51.100.9/30
  MTU 1514 bytes, BW 10000000 Kbit (Max: 10000000 Kbit)

Loopback0 is up, line protocol is up
  Hardware is Loopback interface(s)
  Internet address is 192.0.2.1/32
  MTU 1500 bytes, BW 0 Kbit

Loopback1 is up, line protocol is up
  Hardware is Loopback interface(s)
  Internet address is 198.51.100.130/32
  MTU 1500 bytes, BW 0 Kbit

",
        ),
        (
            "arp",
            "Address         Age        Hardware Addr   State      Type  Interface
198.51.100.1    00:00:41   0000.5e00.5311  Dynamic    ARPA  TenGigE0/0/0/0
",
        ),
        (
            "lldp",
            "------------------------------------------------
Local Interface: TenGigE0/0/0/0
Chassis id: 0000.5e00.5311
Port id: Ethernet1/1
System Name: n1

Total entries displayed: 1
",
        ),
    ] {
        sections.insert(
            name.into(),
            (data.as_bytes().to_vec(), format!("x1/{name}")),
        );
    }
    let withdraw = "external-route withdraw n1 default 203.0.113.2 198.51.100.128/25";
    let layers = [Layer::parse(withdraw).unwrap()];
    for backup in [Backup::Missing, Backup::Empty, Backup::Present] {
        let tables = n1_section(|v| {
            let other = match backup {
                Backup::Missing => return,
                Backup::Empty => serde_json::json!({"answer":{}}),
                Backup::Present => {
                    let mut copy = v.clone();
                    let rows = received_rows(&mut copy);
                    rows.retain(|r| r["ipprefix"] == prefix);
                    let path = &mut rows[0]["TABLE_path"]["ROW_path"][0];
                    path["ipnexthop"] = "198.51.100.2".into();
                    path["aspath"] = "64498 64497".into();
                    copy["default"]["203.0.113.2"]["received-routes"].clone()
                }
            };
            v["default"]["203.0.113.5"] = serde_json::json!({"received-routes":other});
            if matches!(backup, Backup::Present) {
                confirm_nxos_receipt(v, "203.0.113.5");
            }
        });
        let snapshot = assemble_with(devices.clone(), &tables);
        let status = row(&snapshot, "n1", prefix);
        assert_eq!(
            status.2,
            ["203.0.113.2@Ethernet1/2"],
            "{backup:?} {status:?} {:?}",
            snapshot.bgp_routing.as_ref().unwrap().notes
        );
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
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
        assert_eq!(full.bgp_coverage, held.bgp_coverage);
        let run = |e: Estate| {
            let b = e.bgp_routing.as_ref().unwrap();
            assert!(
                !b.input
                    .seeds
                    .iter()
                    .any(|s| s.device == "n1" && s.key == key && s.neighbor == ip("203.0.113.2"))
            );
            let t = e.builder.build().unwrap();
            let packet = |dst: &str| {
                let h = Header::request(ip("203.0.113.65"), ip(dst), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
                Executor::new(&t).run(&q).unwrap()
            };
            let answer = packet("198.51.100.130");
            assert_eq!(answer.branch_count(), 1);
            let branch = answer.branches().next().unwrap();
            let step = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "n1/route")
                .unwrap();
            let detail = &step.reason.detail;
            assert!(!detail.contains("via 203.0.113.2"), "{backup:?} {detail}");
            match backup {
                Backup::Missing => {
                    assert!(
                        detail.contains("alternatives not collected")
                            && detail.contains("203.0.113.5"),
                        "{detail}"
                    );
                    assert!(
                        step.provenance
                            .iter()
                            .any(|p| p.file.as_ref() == format!("layer 1: {withdraw}"))
                    );
                    assert_eq!(branch.verdict.kind(), VerdictKind::Unknown);
                    assert!(answer.reply_of(0).is_none());
                }
                Backup::Empty => {
                    assert_eq!(step.reason.code, ReasonCode::NoRoute, "{detail}");
                    assert_eq!(branch.verdict.kind(), VerdictKind::Drop);
                    assert!(answer.reply_of(0).is_none());
                }
                Backup::Present => {
                    let result = b.result.as_deref().unwrap().as_ref().unwrap();
                    let route = result.routes.route("n1", "default", &key).unwrap();
                    assert!(
                        matches!(&*route, RouteState::Selected(s) if s.best.next_hop == Some(ip("198.51.100.2"))),
                        "{route:?}"
                    );
                    assert!(detail.contains("via 198.51.100.2"), "{detail}");
                    assert!(
                        branch
                            .steps
                            .iter()
                            .any(|s| s.function.as_str() == "x1/route"),
                        "{:?}",
                        branch.verdict
                    );
                    assert_eq!(
                        branch.verdict.kind(),
                        VerdictKind::Deliver,
                        "{:?}",
                        branch.verdict
                    );
                    delivered_reply(&answer, "n1", "198.51.100.130", "203.0.113.65");
                    let reply = answer.reply_of(0).expect("reply from x1");
                    assert_eq!(
                        reply.verdict().unwrap().kind(),
                        VerdictKind::Deliver,
                        "{reply:?}"
                    );
                }
            }
            let control = packet("203.0.113.129");
            assert_eq!(control.verdict().unwrap().kind(), VerdictKind::Drop);
            (answer, control)
        };
        let (a, control_a) = run(full);
        let (b, control_b) = run(held);
        delta::same_path(&a, &b);
        delta::same_path(&control_a, &control_b);
    }
}

#[test]
fn historical_as_set_aggregate_preserves_boundaries_and_loop_evidence() {
    use rsim_routing::bgp::{Reason, RouteKey, RouteState};
    // This exercises configured legacy aggregation of historical tables.
    // Whether a live speaker accepts sets requires separate evidence.
    let config = fixture("n1-config.txt")
        .replace("    remote-as 64499\n", "    remote-as 64501\n")
        .replace("      route-map FROM-ISP in\n", "")
        .replace(
            "    network 203.0.113.64/26",
            "    network 203.0.113.64/26\n    aggregate-address 192.0.2.128/25 as-set summary-only",
        );
    let key = |prefix: &str| RouteKey::unicast(prefix.parse().unwrap());
    for tail in ["{64496,64498}", "{64496,64502}", "{64496,}", "[64496,]"] {
        for reverse in [false, true] {
            let tables = n1_section(|v| {
                let rows = received_rows(v);
                let mut second = rows[0].clone();
                rows[0]["ipprefix"] = "192.0.2.128/26".into();
                rows[0]["TABLE_path"]["ROW_path"][0]["aspath"] = "[64504,64505] 64499 64497".into();
                second["ipprefix"] = "192.0.2.192/26".into();
                second["TABLE_path"]["ROW_path"][0]["aspath"] =
                    format!("(64503) 64499 {tail}").into();
                rows.push(second);
                if reverse {
                    rows.reverse();
                }
                confirm_nxos_receipt(v, "203.0.113.2");
            });
            for clients in [false, true] {
                let mut x1 = fixture("x1-config.txt");
                if !clients {
                    x1.truncate(x1.find(" neighbor 192.0.2.2\n").unwrap());
                    x1.push_str("!\nend\n");
                }
                let mut devices = inputs_with(&config, &x1);
                if !clients {
                    devices.truncate(2);
                }
                let e = assemble_with(devices, &tables);
                let b = e.bgp_routing.as_ref().unwrap();
                let seed = b
                    .input
                    .seeds
                    .iter()
                    .find(|s| s.device == "n1" && s.key == key("192.0.2.192/26"))
                    .unwrap();
                assert!(seed.received);
                assert!(seed.path.spans.iter().any(|s| *s
                    == rsim_core::SourceSpan::row("n1/bgp_routes", if reverse { 1 } else { 3 })));
                let result = b.result.as_deref().unwrap().as_ref().unwrap();
                let summary = key("192.0.2.128/25");
                let local = result.routes.route("n1", "default", &summary).unwrap();
                let xr = result.routes.route("x1", "default", &summary);
                let unread = matches!(tail, "{64496,}" | "[64496,]");
                assert_eq!(seed.path.as_path_known, !unread);
                // Without the clients x1 can receive this route only from n1.
                // With clients, unknown feedback can also affect suppression.
                let combined = |state: Option<&RouteState>| {
                    let Some(RouteState::Unknown(u)) = state else {
                        panic!("{tail} {state:?}")
                    };
                    assert_eq!(u.reason, Reason::ConvergenceNotDetermined, "{u:?}");
                    assert!(
                        u.details
                            .iter()
                            .any(|d| d.starts_with(Reason::PathAttributesNotCollected.text())
                                && d.contains("as path")
                                && d.contains("198.51.100.1")),
                        "{u:?}"
                    );
                    assert!(
                        u.details
                            .iter()
                            .any(|d| d.contains("summary-only aggregate")),
                        "{u:?}"
                    );
                };
                for prefix in ["192.0.2.128/26", "192.0.2.192/26"] {
                    let child = result.routes.route("x1", "default", &key(prefix));
                    if unread && clients {
                        combined(child.as_deref());
                    } else {
                        assert!(
                            child.is_none(),
                            "{tail} {reverse} {prefix} child {child:?} local {local:?} xr {xr:?}"
                        );
                    }
                }
                assert!(matches!(
                    result
                        .routes
                        .route("x1", "default", &key("203.0.113.64/26"))
                        .as_deref(),
                    Some(RouteState::Selected(_))
                ));
                match tail {
                    "{64496,64498}" | "{64496,64502}" => {
                        assert!(seed.path.as_path_known);
                        let RouteState::Selected(s) = &*local else {
                            panic!("{local:?}")
                        };
                        assert!(s.best.as_path_known);
                        if tail == "{64496,64502}" {
                            assert_eq!(
                                s.best.as_path.to_string(),
                                "[64503,64504,64505] 64499 {64496,64497,64502}"
                            );
                            assert!(xr.is_none(), "{xr:?}");
                        } else {
                            assert_eq!(
                                s.best.as_path.to_string(),
                                "[64503,64504,64505] 64499 {64496,64497,64498}"
                            );
                            let Some(RouteState::Selected(s)) = xr.as_deref() else {
                                panic!("{xr:?}")
                            };
                            assert_eq!(
                                s.best.as_path.to_string(),
                                "64501 64499 {64496,64497,64498}"
                            );
                            assert_eq!(s.best.next_hop, Some(ip("198.51.100.1")));
                        }
                    }
                    _ if clients => {
                        combined(Some(&local));
                        combined(xr.as_deref());
                    }
                    _ => {
                        assert!(
                            matches!(&*local, RouteState::Selected(s) if !s.best.as_path_known),
                            "{local:?}"
                        );
                        let Some(RouteState::Unknown(u)) = xr.as_deref() else {
                            panic!("{tail} {xr:?}")
                        };
                        assert_eq!(u.reason, Reason::ConvergenceNotDetermined, "{u:?}");
                        assert_eq!(u.details.len(), 1, "{u:?}");
                        assert!(
                            u.details
                                .iter()
                                .all(|d| d.starts_with(Reason::PathAttributesNotCollected.text())
                                    && d.contains("as path")
                                    && d.contains("198.51.100.1")),
                            "{u:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn cross_family_withdrawal_cannot_use_an_empty_sibling_as_negative_evidence() {
    use rsim_ingest::bgp::Outcome;
    use rsim_routing::bgp::Family;
    let v4 = "203.0.113.2";
    let v6 = "2001:db8:1::2";
    let config = fixture("n1-config.txt")
        .replace(
            "  ip address 203.0.113.65/26",
            "  ip address 203.0.113.65/26\n  ipv6 address 2001:db8:3::1/64",
        )
        .replace(
            "  ip address 203.0.113.1/30",
            "  ip address 203.0.113.1/30\n  ipv6 address 2001:db8:1::1/64",
        )
        .replace(
            "      route-map FROM-ISP in",
            "    address-family ipv6 unicast",
        )
        + "  neighbor 2001:db8:1::2\n    remote-as 64499\n    address-family ipv6 unicast\n    address-family ipv4 unicast\n";
    for (primary, other, prefix, src, dst, sibling) in [
        (
            v4,
            v6,
            "198.51.100.128/25",
            "203.0.113.70",
            "198.51.100.130",
            Family::Ipv6Unicast,
        ),
        (
            v6,
            v4,
            "2001:db8:2::/64",
            "2001:db8:3::70",
            "2001:db8:2::130",
            Family::Ipv4Unicast,
        ),
    ] {
        let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
        let Input::Nxos {
            collected,
            sections,
            ..
        } = &mut devices[0]
        else {
            unreachable!()
        };
        sections.insert("rib_ipv6".into(), (b"{}".to_vec(), "n1/rib_ipv6".into()));
        let target = collected
            .routes
            .iter_mut()
            .find(|r| r.prefix == "198.51.100.128/25")
            .unwrap();
        target.prefix = prefix.into();
        target.next_hop = Some(primary.into());
        for (prefix, protocol, interface) in [
            ("2001:db8:1::/64", "direct", "Ethernet1/2"),
            ("2001:db8:1::1/128", "local", "Ethernet1/2"),
            ("2001:db8:3::/64", "direct", "Ethernet1/3"),
            ("2001:db8:3::1/128", "local", "Ethernet1/3"),
        ] {
            let mut r = collected
                .routes
                .iter()
                .find(|r| r.prefix == "203.0.113.0/30")
                .unwrap()
                .clone();
            r.prefix = prefix.into();
            r.protocol = protocol.into();
            r.interface = Some(interface.into());
            r.span = row_span("n1", "routes", "b1", collected.routes.len() as u64);
            collected.routes.push(r);
        }
        let withdraw = format!("external-route withdraw n1 default {primary} {prefix}");
        let layers = [Layer::parse(&withdraw).unwrap()];
        for outcome in [Outcome::CompleteEmpty, Outcome::Failed] {
            let tables = n1_section(|v| {
                let rows = received_rows(v);
                rows.retain(|r| r["ipprefix"] == "198.51.100.128/25");
                rows[0]["ipprefix"] = prefix.into();
                rows[0]["TABLE_path"]["ROW_path"][0]["ipnexthop"] = primary.into();
                let mut answer = v["default"][v4]["received-routes"].clone();
                if primary == v6 {
                    let afi =
                        &mut answer["answer"]["TABLE_vrf"]["ROW_vrf"][0]["TABLE_afi"]["ROW_afi"][0];
                    afi["afi"] = "2".into();
                    afi["TABLE_safi"]["ROW_safi"][0]["af-name"] = "IPv6 Unicast".into();
                }
                let read = if outcome == Outcome::CompleteEmpty {
                    serde_json::json!({"answer":{}})
                } else {
                    serde_json::json!({"failed":"unavailable"})
                };
                v["default"][primary] = serde_json::json!({"received-routes":answer});
                v["default"][other] = serde_json::json!({"received-routes":read});
                v["BLUE"][other] = serde_json::json!({"received-routes":{"answer":{}}});
            });
            let snapshot = assemble_with(devices.clone(), &tables);
            let coverage = &snapshot.bgp_coverage["n1"].commands;
            for (vrf, expected) in [("default", outcome), ("BLUE", Outcome::CompleteEmpty)] {
                assert!(
                    coverage.iter().any(|c| c.vrf == vrf
                        && c.peer == ip(other)
                        && c.family == sibling
                        && c.outcome == expected),
                    "{coverage:?}"
                );
            }
            assert_eq!(row(&snapshot, "n1", prefix).0, Category::Seeded);
            let twin = snapshot.builder.build().unwrap();
            let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
            let full =
                estate::assemble_scenario(devices.clone(), &tables, &BTreeMap::new(), &layers)
                    .unwrap();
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
            let run = |e: Estate| {
                let t = e.builder.build().unwrap();
                let h = Header::request(ip(src), ip(dst), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
                let a = Executor::new(&t).run(&q).unwrap();
                assert_eq!(a.branch_count(), 1);
                let branch = a.branches().next().unwrap();
                let detail = &branch
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "n1/route")
                    .unwrap()
                    .reason
                    .detail;
                assert!(
                    detail.contains("alternatives not collected") && detail.contains(other),
                    "{withdraw} {outcome:?} {detail}"
                );
                assert_eq!(branch.verdict.kind(), rsim_core::VerdictKind::Unknown);
                assert!(a.reply_of(0).is_none());
                a
            };
            delta::same_path(&run(full), &run(held));
        }
    }
}

#[test]
fn nxos_community_overrides_change_xr_forwarding_without_a_version_section() {
    use rsim_routing::bgp::{Community, RouteKey, RouteState};
    // The snapshots carry configuration, RIBs and peer rows, with no image
    // metadata. Compare the selected platform profile with explicit options.
    let x1 = fixture("x1-config.txt")
        .replace("route-policy FROM-N1\n","community-set TARGET\n  64496:100\nend-set\n!\nroute-policy FROM-N1\n")
        .replace("if destination in ANYCAST then\n    set local-preference 200",
                 "if community matches-any TARGET then\n    set local-preference 200\n  else\n    set local-preference 50");
    let hashes = BTreeMap::from([
        (("x1".into(), "config".into()), "base".into()),
        (("n1".into(), "config".into()), "base".into()),
    ]);
    for (command, sends) in [
        ("", false),
        ("send-community extended", false),
        ("send-community standard", true),
        ("send-community both", true),
    ] {
        let n1=fixture("n1-config.txt").replace("router bgp 64501","route-map TAG-XR permit 10\n  set community 64496:100 additive\nrouter bgp 64501").replace(
        "    description x1\n    address-family ipv4 unicast",&format!("    description x1\n    address-family ipv4 unicast\n      route-map TAG-XR out\n      {command}"));
        let layers = [("x1", x1.clone()), ("n1", n1)].map(|(device, text)| {
            Layer::Source(SourcePatch::ReplaceSection {
                device: device.into(),
                section: "config".into(),
                base_blob_hash: "base".into(),
                text,
            })
        });
        let (full, held) = on_held_base(&layers, &hashes);
        let run = |e: Estate| {
            let b = e.bgp_routing.as_ref().unwrap();
            let result = b.result.as_deref().unwrap().as_ref().unwrap();
            let route = result
                .routes
                .route(
                    "x1",
                    "default",
                    &RouteKey::unicast("203.0.113.128/26".parse().unwrap()),
                )
                .unwrap();
            let RouteState::Selected(s) = &*route else {
                panic!("{command} {route:?}")
            };
            let (winner, hop) = if sends {
                ("198.51.100.1", "198.51.100.1")
            } else {
                ("192.0.2.2", "198.51.100.6")
            };
            assert_eq!(s.best.peer.address, Some(ip(winner)), "{command} {s:?}");
            assert_eq!(
                s.best.communities.contains(&Community::new(64496, 100)),
                sends
            );
            let t = e.builder.build().unwrap();
            let h = Header::request(ip("198.51.100.10"), ip("203.0.113.130"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let q = Query::path(&t, &h).with_ingress("x1", "TenGigE0/0/0/2");
            let a = Executor::new(&t).run(&q).unwrap();
            assert_eq!(a.branch_count(), 1);
            let branch = a.branches().next().unwrap();
            let detail = &branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "x1/route")
                .unwrap()
                .reason
                .detail;
            assert!(detail.contains(hop), "{command} {detail}");
            assert!(
                matches!(branch.verdict,rsim_core::Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::IncompleteTable && r.detail.contains(hop)),
                "{:?}",
                branch.verdict
            );
            assert!(a.reply_of(0).is_none());
            a
        };
        delta::same_path(&run(full), &run(held));
    }
}

#[test]
fn withdrawal_distinguishes_missing_and_partial_backup_commands_in_packet_reasons() {
    use rsim_core::{ReasonCode, Verdict, VerdictKind};
    use rsim_ingest::bgp::Outcome;
    let config = fixture("n1-config.txt").replace("203.0.113.1/30", "203.0.113.1/29")
        + "  neighbor 203.0.113.5\n    remote-as 64499\n    address-family ipv4 unicast\n";
    let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    collected
        .routes
        .iter_mut()
        .find(|r| r.prefix == "203.0.113.0/30")
        .unwrap()
        .prefix = "203.0.113.0/29".into();
    let withdraw = "external-route withdraw n1 default 203.0.113.2 198.51.100.128/25";
    for (partial, expected) in [
        (true, ReasonCode::IncompleteTable),
        (false, ReasonCode::NotCollected),
    ] {
        let tables = n1_section(|v| {
            if partial {
                let mut copy = v.clone();
                let rows = received_rows(&mut copy);
                rows[0]["TABLE_path"]["ROW_path"][0]["ipnexthop"] = "203.0.113.5".into();
                rows[1]["ipprefix"] = "198.51.100.128/99".into();
                v["default"]["203.0.113.5"]["received-routes"] =
                    copy["default"]["203.0.113.2"]["received-routes"].clone();
            }
        });
        let e = scenario_of(devices.clone(), &tables, &[withdraw]).unwrap();
        let coverage = &e.bgp_coverage["n1"].commands;
        let command = coverage.iter().find(|c| c.peer == ip("203.0.113.5"));
        assert_eq!(
            command.map(|c| c.outcome),
            partial.then_some(Outcome::Partial)
        );
        let t = e.builder.build().unwrap();
        let packet = |dst: &str| {
            let h = Header::request(ip("203.0.113.70"), ip(dst), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
            Executor::new(&t).run(&q).unwrap()
        };
        assert_eq!(
            packet("203.0.113.129").verdict().unwrap().kind(),
            VerdictKind::Drop
        );
        let a = packet("198.51.100.130");
        let Verdict::Unknown(reason) = a.verdict().unwrap() else {
            panic!("{:?}", a.verdict())
        };
        assert!(reason.detail.contains("203.0.113.5"), "{reason:?}");
        assert_eq!(reason.code, expected, "partial={partial} {reason:?}");
        assert!(a.reply_of(0).is_none());
    }
}

#[test]
fn vyos_reflected_policy_controls_the_installed_winner_and_keeps_local_exports_separate() {
    use rsim_core::{ReasonCode, Verdict};
    use rsim_routing::bgp::{Offer, RouteKey, RouteState, export};
    use serde_json::json;
    // n1, rr and n2 share a subnet. n1 receives a competing eBGP route,
    // but does not offer it back to rr.
    let config=fixture("n1-config.txt")
        .replace("198.51.100.1/30","198.51.100.1/29")
        .replace("set local-preference 150","set local-preference 200")
        .replace("router bgp 64501","route-map HOLD deny 10\nrouter bgp 64501")
        .replace("remote-as 64502\n    description x1\n    address-family ipv4 unicast","remote-as 64501\n    description rr\n    address-family ipv4 unicast\n      route-map HOLD out");
    let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
    devices.truncate(1);
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    collected
        .routes
        .iter_mut()
        .find(|r| r.prefix == "198.51.100.0/30")
        .unwrap()
        .prefix = "198.51.100.0/29".into();
    let data = |name: &str, rows: &[(&str, &str, &str)]| Collected {
        routes: rows
            .iter()
            .enumerate()
            .map(|(i, &(prefix, protocol, iface))| RouteRow {
                vrf: "default".into(),
                prefix: prefix.into(),
                protocol: protocol.into(),
                selected: true,
                next_hop: None,
                interface: Some(iface.into()),
                kind: None,
                active: None,
                span: row_span(name, "routes", "b1", i as u64),
                distance: None,
                metric: None,
            })
            .collect(),
        ..Collected::default()
    };
    devices.push(Input::Nxos {
        name: "n2".into(),
        file: "n2/config".into(),
        sections: BTreeMap::new(),
        collected: data(
            "n2",
            &[
                ("198.51.100.0/29", "direct", "Ethernet1/1"),
                ("198.51.100.3/32", "local", "Ethernet1/1"),
                ("198.51.100.128/25", "static", "Null0"),
            ],
        ),
        config: b"hostname n2
feature bgp
interface Ethernet1/1
  no switchport
  ip address 198.51.100.3/29
  no shutdown
ip route 198.51.100.128/25 Null0
router bgp 64501
  router-id 192.0.2.13
  address-family ipv4 unicast
    network 198.51.100.128/25
  neighbor 198.51.100.2
    remote-as 64501
    address-family ipv4 unicast
"
        .to_vec(),
    });
    let config = |allow: bool, deny: bool, source_client: bool, target_client: bool| {
        let mut v = json!({
            "interfaces":{"ethernet":{"eth0":{"address":["198.51.100.2/29"]},"eth1":{"address":["192.0.2.65/27"]}}},
            "policy":{"route-map":{"TO-N1":{"rule":{"10":{"action":"permit","set":{"local-preference":"300"}}}}}},
            "protocols":{"bgp":{
                "system-as":"64501","parameters":{"router-id":"192.0.2.12"},
                "address-family":{"ipv4-unicast":{"network":{"192.0.2.64/27":{}}}},
                "neighbor":{
                    "198.51.100.1":{"remote-as":"64501","address-family":{"ipv4-unicast":{"route-map":{"export":"TO-N1"}}}},
                    "198.51.100.3":{"remote-as":"64501","address-family":{"ipv4-unicast":{}}}
                }
            }}
        });
        if deny {
            v["policy"]["route-map"]["TO-N1"]["rule"]["10"] = json!({"action":"deny"});
        }
        let bgp = &mut v["protocols"]["bgp"];
        if allow {
            bgp["parameters"]["route-reflector-allow-outbound-policy"] = json!({});
        }
        for (addr, client) in [
            ("198.51.100.3", source_client),
            ("198.51.100.1", target_client),
        ] {
            if client {
                bgp["neighbor"][addr]["address-family"]["ipv4-unicast"]["route-reflector-client"] =
                    json!({});
            }
        }
        v.to_string()
    };
    devices.push(Input::Vyos {
        name: "rr".into(),
        file: "rr/config".into(),
        config: config(false, false, true, true).into_bytes(),
        collected: data(
            "rr",
            &[
                ("198.51.100.0/29", "connected", "eth0"),
                ("192.0.2.64/27", "connected", "eth1"),
            ],
        ),
    });
    let tables = n1_tables(&[]);
    let hashes = BTreeMap::from([(("rr".into(), "config".into()), "base".into())]);
    let snapshot = assemble_with(devices.clone(), &tables);
    assert_eq!(
        row(&snapshot, "n1", "198.51.100.128/25").0,
        Category::Seeded,
        "{:?}",
        gaps(&snapshot)
    );
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    for (source_client, target_client, deny) in [
        (true, true, false),
        (true, false, false),
        (false, true, false),
        (false, false, false),
        (true, true, true),
    ] {
        for allow in [false, true] {
            let text = config(allow, deny, source_client, target_client);
            let layers = [Layer::Source(SourcePatch::ReplaceSection {
                device: "rr".into(),
                section: "config".into(),
                base_blob_hash: "base".into(),
                text,
            })];
            let full =
                estate::assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
            let held = estate::assemble_scenario_on(
                &base,
                &twin,
                devices.clone(),
                &tables,
                &hashes,
                &layers,
            )
            .unwrap();
            delta::same(&full, &held, &twin);
            let run = |e: Estate| {
                let b = e.bgp_routing.as_ref().unwrap();
                assert_eq!(b.input.sessions.len(), 2, "{:?}", b.gaps);
                let rr = b.input.processes.iter().find(|p| p.device == "rr").unwrap();
                assert_eq!(rr.options.allow_reflected_policy, allow);
                let result = b.result.as_deref().unwrap().as_ref().unwrap();
                let best = |d: &str, key: &RouteKey| {
                    let state = result.routes.route(d, "default", key);
                    let Some(RouteState::Selected(s)) = state.as_deref() else {
                        panic!("{d} {key:?} {state:?} {:?}", b.gaps)
                    };
                    s.best.clone()
                };
                let target = RouteKey::unicast("198.51.100.128/25".parse().unwrap());
                let local = RouteKey::unicast("192.0.2.64/27".parse().unwrap());
                let sent = |key: &RouteKey| {
                    export(
                        rr,
                        &rr.neighbors[&ip("198.51.100.1")],
                        ip("198.51.100.2"),
                        key,
                        &best("rr", key),
                    )
                };
                assert_eq!(best("rr", &target).local_pref, Some(100));
                let reflected = !deny && (source_client || target_client);
                if reflected {
                    let Offer::Path(path) = sent(&target) else {
                        panic!("{:?}", sent(&target))
                    };
                    assert_eq!(path.local_pref, Some(if allow { 300 } else { 100 }));
                    assert_eq!(path.originator_id, Some("192.0.2.13".parse().unwrap()));
                    assert_eq!(
                        path.cluster_list,
                        ["192.0.2.12".parse::<std::net::Ipv4Addr>().unwrap()]
                    );
                    assert_eq!(path.next_hop, Some(ip("198.51.100.3")));
                } else {
                    assert_eq!(sent(&target), Offer::None);
                }
                if deny {
                    assert_eq!(sent(&local), Offer::None);
                } else {
                    assert!(
                        matches!(sent(&local),Offer::Path(p) if p.local_pref==Some(300) && p.originator_id.is_none()),
                        "{:?}",
                        sent(&local)
                    );
                }
                let (preference, hop) = if reflected && allow {
                    (300, "198.51.100.3")
                } else {
                    (200, "203.0.113.2")
                };
                let selected = best("n1", &target);
                assert_eq!(selected.local_pref, Some(preference));
                assert_eq!(selected.next_hop, Some(ip(hop)));
                let t = e.builder.build().unwrap();
                let h = Header::request(ip("203.0.113.70"), ip("198.51.100.130"), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
                let a = Executor::new(&t).run(&q).unwrap();
                assert_eq!(a.branch_count(), 1);
                let branch = a.branches().next().unwrap();
                let route = branch
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "n1/route")
                    .unwrap();
                assert!(route.reason.detail.contains(hop), "{:?}", route.reason);
                assert!(
                    matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(hop)),
                    "{:?}",
                    branch.verdict
                );
                assert!(a.reply_of(0).is_none());
                a
            };
            delta::same_path(&run(full), &run(held));
        }
    }
}

#[test]
fn xr_enforcement_changes_reflected_sets_without_bypassing_a_deny() {
    use rsim_core::{ReasonCode, Verdict};
    use rsim_routing::bgp::{RouteKey, RouteState};
    let key = RouteKey::unicast("192.0.2.64/27".parse().unwrap());
    let hashes = BTreeMap::from([(("x1".into(), "config".into()), "base".into())]);
    for enforce in [false, true] {
        for deny in [false, true] {
            let rule = if deny {
                "drop"
            } else {
                "set local-preference 300\n  pass"
            };
            let option = if enforce {
                " ibgp policy out enforce-modifications\n"
            } else {
                ""
            };
            let text=fixture("x1-config.txt")
                .replace("router bgp 64502\n",&format!("route-policy TO-X3\n  {rule}\nend-policy\n!\nrouter bgp 64502\n{option}"))
                .replace("  description x3\n  update-source Loopback0\n  address-family ipv4 unicast\n","  description x3\n  update-source Loopback0\n  address-family ipv4 unicast\n   route-policy TO-X3 out\n");
            let layers = [Layer::Source(SourcePatch::ReplaceSection {
                device: "x1".into(),
                section: "config".into(),
                base_blob_hash: "base".into(),
                text,
            })];
            let (full, held) = on_held_base(&layers, &hashes);
            let run = |e: Estate| {
                let b = e.bgp_routing.as_ref().unwrap();
                let result = b.result.as_deref().unwrap().as_ref().unwrap();
                let rr = result.routes.route("x1", "default", &key).unwrap();
                assert!(
                    matches!(&*rr,RouteState::Selected(s) if s.best.local_pref==Some(100)),
                    "{rr:?}"
                );
                let child = result.routes.route("x3", "default", &key);
                if deny {
                    assert!(child.is_none(), "{child:?}");
                } else {
                    let Some(RouteState::Selected(s)) = child.as_deref() else {
                        panic!("{child:?}")
                    };
                    assert_eq!(s.best.local_pref, Some(if enforce { 300 } else { 100 }));
                    assert_eq!(s.best.next_hop, Some(ip("192.0.2.2")));
                    assert_eq!(s.best.originator_id, Some("192.0.2.2".parse().unwrap()));
                    assert_eq!(
                        s.best.cluster_list,
                        ["192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap()]
                    );
                }
                let t = e.builder.build().unwrap();
                let h = Header::request(ip("198.51.100.9"), ip("192.0.2.70"), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let q = Query::path(&t, &h).with_ingress("x3", "TenGigE0/0/0/0");
                let a = Executor::new(&t).run(&q).unwrap();
                assert_eq!(a.branch_count(), 1);
                let branch = a.branches().next().unwrap();
                if deny {
                    assert!(
                        matches!(branch.verdict,Verdict::Drop(r) if r.code==ReasonCode::NoRoute),
                        "{:?}",
                        branch.verdict
                    );
                } else {
                    assert!(
                        matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains("198.51.100.9")),
                        "{:?}",
                        branch.verdict
                    );
                }
                assert!(a.reply_of(0).is_none());
                a
            };
            delta::same_path(&run(full), &run(held));
        }
    }
}

#[test]
fn iosxe_conflicting_neighbor_ids_cannot_select_an_exit_by_row_order() {
    use rsim_core::{SourceSpan, Verdict};
    use rsim_routing::bgp::{Decision, Reason, RouteKey, RouteState, decide};
    // IOS XE 17.9, one eBGP path. The peers share a connected /29.
    // The local router has no external default or ARP for either peer.
    let config = b"hostname edge
interface GigabitEthernet1
 ip address 192.0.2.2 255.255.255.248
 no shutdown
!
interface GigabitEthernet2
 ip address 198.51.100.1 255.255.255.0
 no shutdown
!
router bgp 64501
 bgp router-id 198.51.100.200
 bgp bestpath compare-routerid
 neighbor 192.0.2.1 remote-as 64502
 neighbor 192.0.2.3 remote-as 64502
!
end
";
    let rib = b"Gateway of last resort is not set

C    192.0.2.0/29 is directly connected, GigabitEthernet1
L    192.0.2.2/32 is directly connected, GigabitEthernet1
C    198.51.100.0/24 is directly connected, GigabitEthernet2
L    198.51.100.1/32 is directly connected, GigabitEthernet2
";
    let devices = vec![Input::Iosxe {
        name: "edge".into(),
        file: "edge/config".into(),
        config: config.to_vec(),
        collected: Collected::default(),
        sections: BTreeMap::from([(
            "rib_global".into(),
            (rib.to_vec(), "edge/rib_global".into()),
        )]),
    }];
    let summary = b"BGP router identifier 198.51.100.200, local AS number 64501
Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
192.0.2.1       4        64502    1201    1199       12    0    0 1d02h           0
192.0.2.3       4        64502    1201    1199       12    0    0 1d02h           0
";
    let block = |peer, id| {
        format!(
            "BGP neighbor is 192.0.2.{peer}, remote AS 64502, external link\n  BGP version 4, remote router ID 198.51.100.{id}\n"
        )
    };
    let family = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
    for (ids, path, winner) in [
        (&[1][..], "64502", Some("192.0.2.1")),
        (&[99], "64502", Some("192.0.2.3")),
        (&[1, 99], "64502", None),
        (&[99, 1], "64502", None),
        (&[99, 99], "64502", Some("192.0.2.3")),
        (&[1, 99], "64502,64503", Some("192.0.2.3")),
        (&[1], "64502", Some("192.0.2.1")),
    ] {
        let detail = ids.iter().map(|&id| block(1, id)).collect::<String>() + &block(3, 50);
        let source = "edge/bgp_neighbors";
        let tables = BTreeMap::from([(
            "edge".into(),
            BTreeMap::from([
                (
                    "bgp_sessions".into(),
                    Section::Fresh(summary.to_vec(), "edge/bgp_sessions".into()),
                ),
                (
                    "bgp_neighbors".into(),
                    Section::Fresh(detail.into_bytes(), source.into()),
                ),
            ]),
        )]);
        let layers = [(1, path), (3, "64502")].map(|(peer, as_path)| {
            Layer::parse(&format!(
                "external-route inject edge default 192.0.2.{peer} 203.0.113.0/24 as-path {as_path}"
            ))
            .unwrap()
        });
        let e =
            estate::assemble_scenario(devices.clone(), &tables, &BTreeMap::new(), &layers).unwrap();
        let computation = e.bgp_routing.as_ref().unwrap();
        let seed = computation
            .input
            .seeds
            .iter()
            .find(|s| s.neighbor == ip("192.0.2.1"))
            .unwrap();
        let reports: Vec<_> = seed
            .path
            .spans
            .iter()
            .filter(|s| s.file.as_ref() == source)
            .cloned()
            .collect();
        let expected: BTreeSet<_> = (0..ids.len() as u32)
            .map(|i| SourceSpan::new(source, i * 2 + 1, i * 2 + 2))
            .collect();
        assert_eq!(reports.len(), expected.len());
        assert_eq!(reports.into_iter().collect::<BTreeSet<_>>(), expected);
        let result = computation.result.as_deref().unwrap().as_ref().unwrap();
        let selected = result.routes.route("edge", "default", &family).unwrap();
        match (winner, &*selected) {
            (Some(expected), RouteState::Selected(s)) => {
                assert_eq!(s.best.peer.address, Some(ip(expected)))
            }
            (None, RouteState::Unknown(u)) => {
                let process = &computation.input.processes[0];
                let paths: Vec<_> = computation
                    .input
                    .seeds
                    .iter()
                    .map(|seed| seed.path.clone())
                    .collect();
                assert_eq!(paths.len(), 2);
                let Decision::Unknown(cause) =
                    decide(&paths, &process.options, process.profile().as_ref())
                else {
                    panic!("the IDs can reverse this decision")
                };
                assert_eq!(cause.reason, Reason::RouterIdNotKnown);
                assert_eq!(
                    cause.details,
                    BTreeSet::from([
                        "conflicting router IDs [198.51.100.1, 198.51.100.99] for 192.0.2.1".into()
                    ])
                );
                // Convergence records the cause from each dependent decision.
                assert_eq!(u.reason, Reason::ConvergenceNotDetermined);
                assert_eq!(u.details, BTreeSet::from([cause.to_string()]));
            }
            _ => panic!("{ids:?} AS path {path}: {selected:?}"),
        }
        let twin = e.builder.build().unwrap();
        let packet = Header::request(ip("198.51.100.5"), ip("203.0.113.9"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
        let answer = Executor::new(&twin)
            .run(
                &Query::path(&twin, &packet)
                    .with_ingress("edge", "GigabitEthernet2")
                    .without_reply(),
            )
            .unwrap();
        assert_eq!(answer.branch_count(), 1);
        let branch = answer.branches().next().unwrap();
        let lookup = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == "edge/route")
            .unwrap();
        if let Some(next) = winner {
            assert!(
                matches!(branch.verdict,Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::IncompleteTable&&r.detail.contains(next)),
                "{:?}",
                branch.verdict
            );
            assert!(
                lookup.reason.detail.contains(&format!("via {next}")),
                "{:?}",
                lookup.reason
            );
        } else {
            assert!(
                !lookup.reason.detail.contains("via 192.0.2."),
                "{:?}",
                lookup.reason
            );
            assert!(
                matches!(branch.verdict, Verdict::Unknown(r) if r.detail.contains("conflicting router IDs")&&r.detail.contains("192.0.2.1")),
                "{:?}",
                branch.verdict
            );
        }
    }
}

#[test]
fn nxos_compares_current_peer_ids_after_an_external_injection() {
    use rsim_ingest::collected::{LinkRow, NeighbourRow};
    // NX-OS needs an observed main-table default for each external
    // gateway. The injected /24 is more specific than either default.
    let config = b"hostname n1
feature bgp
ip route 0.0.0.0/0 192.0.2.1
ip route 0.0.0.0/0 192.0.2.3
interface Ethernet1/1
  no switchport
  ip address 192.0.2.2/29
  no shutdown
interface Ethernet1/2
  no switchport
  ip address 198.51.100.1/24
  no shutdown
router bgp 64501
  router-id 198.51.100.1
  bestpath compare-routerid
  address-family ipv4 unicast
    maximum-paths 1
  neighbor 192.0.2.1
    remote-as 64502
    address-family ipv4 unicast
  neighbor 192.0.2.3
    remote-as 64502
    address-family ipv4 unicast
";
    let devices = vec![Input::Nxos {
        name: "n1".into(),
        file: "n1/config".into(),
        config: config.to_vec(),
        sections: BTreeMap::new(),
        collected: Collected {
            links: [1, 2]
                .into_iter()
                .map(|port| LinkRow {
                    interface: format!("Ethernet1/{port}").into(),
                    mac: Some(format!("00:00:5e:00:53:1{port}").into()),
                    admin_up: None,
                    oper_state: None,
                    parent: None,
                    vlan: None,
                    span: row_span("n1", "links", "b2", port),
                })
                .collect(),
            neighbours: [1, 3]
                .into_iter()
                .map(|host| NeighbourRow {
                    interface: "Ethernet1/1".into(),
                    ip: format!("192.0.2.{host}").into(),
                    mac: Some(format!("00:00:5e:00:53:2{host}").into()),
                    state: None,
                    span: row_span("n1", "neighbours", "b3", host),
                })
                .collect(),
            routes: [
                ("192.0.2.0/29", "Ethernet1/1", None),
                ("198.51.100.0/24", "Ethernet1/2", None),
                ("0.0.0.0/0", "Ethernet1/1", Some("192.0.2.1")),
                ("0.0.0.0/0", "Ethernet1/1", Some("192.0.2.3")),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, (prefix, interface, gateway))| RouteRow {
                vrf: "default".into(),
                prefix: prefix.into(),
                protocol: if gateway.is_some() {
                    "static"
                } else {
                    "direct"
                }
                .into(),
                selected: true,
                next_hop: gateway.map(Into::into),
                interface: Some(interface.into()),
                kind: None,
                active: None,
                span: row_span("n1", "routes", "b1", i as u64),
                distance: None,
                metric: None,
            })
            .collect(),
            ..Collected::default()
        },
    }];
    let summary = serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_neighbor":{"ROW_neighbor":[
        {"neighbor-id":"192.0.2.1","remoteas":"64502","state":"Established"},
        {"neighbor-id":"192.0.2.3","remoteas":"64502","state":"Established"}
    ]}}]}});
    let layers = [1, 3].map(|peer| {
        Layer::parse(&format!(
            "external-route inject n1 default 192.0.2.{peer} 203.0.113.0/24 as-path 64502"
        ))
        .unwrap()
    });
    for (a, b, expected) in [
        (20, 10, "192.0.2.3"),
        (10, 20, "192.0.2.1"),
        (20, 10, "192.0.2.3"),
    ] {
        let detail = serde_json::json!({"TABLE_neighbor":{"ROW_neighbor":[
            {"vrf":"default","neighbor":"192.0.2.1","remote-id":format!("198.51.100.{a}")},
            {"vrf":"default","neighbor":"192.0.2.3","remote-id":format!("198.51.100.{b}")}
        ]}});
        let tables = BTreeMap::from([(
            "n1".to_string(),
            BTreeMap::from([
                (
                    "bgp_sessions".to_string(),
                    Section::Fresh(summary.to_string().into_bytes(), "n1/bgp_sessions".into()),
                ),
                (
                    "bgp_neighbors".to_string(),
                    Section::Fresh(detail.to_string().into_bytes(), "n1/bgp_neighbors".into()),
                ),
            ]),
        )]);
        for (changes, chosen, handoff) in [
            (&layers[..], expected, false),
            (&layers[..], expected, true),
            (&layers[..1], "192.0.2.1", true),
        ] {
            let mut input = devices.clone();
            if !handoff {
                let Input::Nxos {
                    config, collected, ..
                } = &mut input[0]
                else {
                    unreachable!()
                };
                collected.routes.retain(|row| row.next_hop.is_none());
                *config = std::str::from_utf8(config)
                    .unwrap()
                    .replace(
                        "ip route 0.0.0.0/0 192.0.2.1\nip route 0.0.0.0/0 192.0.2.3\n",
                        "",
                    )
                    .into_bytes();
            }
            let estate =
                estate::assemble_scenario(input, &tables, &BTreeMap::new(), changes).unwrap();
            let twin = estate.builder.build().unwrap();
            let packet = Header::request(ip("198.51.100.200"), ip("203.0.113.5"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443)
                .with_tcp_flags(2);
            let a = Executor::new(&twin)
                .run(
                    &Query::path(&twin, &packet)
                        .with_ingress("n1", "Ethernet1/2")
                        .without_reply(),
                )
                .unwrap();
            assert_eq!(a.branch_count(), 1);
            let b = a.branches().next().unwrap();
            let route = b
                .steps
                .iter()
                .find(|step| step.function.as_str() == "n1/route")
                .unwrap();
            assert!(
                route
                    .reason
                    .detail
                    .contains(&format!("via {chosen} on Ethernet1/1")),
                "{:?}",
                route.reason
            );
            assert!(
                route
                    .provenance
                    .iter()
                    .any(|s| s.file.as_ref() == "n1/bgp_neighbors"),
                "{:?}",
                route.provenance
            );
            assert!(
                b.steps.iter().any(
                    |s| s.function.as_str() == "n1/nexthop" && s.reason.detail.contains(chosen)
                ),
                "{:?}",
                b.verdict
            );
            if handoff {
                assert!(
                    matches!(b.verdict, rsim_core::Verdict::Exit(at)
                    if at.device.as_str() == "n1" && at.interface.as_str() == "Ethernet1/1"),
                    "{:?}",
                    b.verdict
                );
            } else {
                assert!(
                    matches!(b.verdict, rsim_core::Verdict::Unknown(reason)
                    if reason.code == rsim_core::ReasonCode::NoLink),
                    "{:?}",
                    b.verdict
                );
            }
        }
    }
}

#[test]
fn outside_backup_edits_and_recovery_preserve_exact_peer_scope() {
    use rsim_core::{ReasonCode, Verdict, VerdictKind};
    #[derive(Debug, Clone, Copy)]
    enum Expect {
        Via(&'static str),
        Missing,
        Default,
    }
    let primary = "203.0.113.2";
    let backup = "203.0.113.3";
    let prefix = "198.51.100.128/25";
    let config = b"hostname n1
feature bgp
interface Ethernet1/2
  no switchport
  ip address 203.0.113.1/24
  no shutdown
interface Ethernet1/3
  no switchport
  ip address 192.0.2.1/24
  no shutdown
ip route 0.0.0.0/0 Null0
route-map PRIMARY permit 10
  set local-preference 150
router bgp 64501
  router-id 192.0.2.1
  address-family ipv4 unicast
  neighbor 203.0.113.2
    remote-as 64499
    address-family ipv4 unicast
      route-map PRIMARY in
  neighbor 203.0.113.3
    remote-as 64498
    address-family ipv4 unicast
";
    let rows = [
        ("203.0.113.0/24", "direct", None, "Ethernet1/2"),
        ("203.0.113.1/32", "local", None, "Ethernet1/2"),
        ("192.0.2.0/24", "direct", None, "Ethernet1/3"),
        ("192.0.2.1/32", "local", None, "Ethernet1/3"),
        ("0.0.0.0/0", "static", None, "Null0"),
        (prefix, "bgp-64501", Some(primary), "Ethernet1/2"),
    ];
    let devices = vec![Input::Nxos {
        name: "n1".into(),
        file: "n1/config".into(),
        config: config.to_vec(),
        sections: BTreeMap::new(),
        collected: Collected {
            routes: rows
                .into_iter()
                .enumerate()
                .map(|(i, (prefix, protocol, hop, interface))| RouteRow {
                    vrf: "default".into(),
                    prefix: prefix.into(),
                    protocol: protocol.into(),
                    selected: true,
                    next_hop: hop.map(Into::into),
                    interface: Some(interface.into()),
                    kind: None,
                    active: None,
                    span: row_span("n1", "routes", "b1", i as u64),
                    distance: None,
                    metric: None,
                })
                .collect(),
            ..Collected::default()
        },
    }];
    let withdraw = "external-route withdraw n1 default 203.0.113.2 198.51.100.128/25";
    let remove_backup = "external-route withdraw n1 default 203.0.113.3 198.51.100.128/25";
    let inject =
        "external-route inject n1 default 203.0.113.3 198.51.100.128/25 as-path 64498,64497";
    let down = "session-down bgp n1 default 203.0.113.2";
    let down_backup = "session-down bgp n1 default 203.0.113.3";
    for availability in ["sessions", "empty", "known"] {
        let mut tables = if availability == "sessions" {
            BTreeMap::new()
        } else {
            n1_section(|v| {
                let rows = received_rows(v);
                rows.retain(|r| r["ipprefix"] == prefix);
                let mut copy = v.clone();
                if availability == "known" {
                    let path = &mut received_rows(&mut copy)[0]["TABLE_path"]["ROW_path"][0];
                    path["ipnexthop"] = backup.into();
                    path["aspath"] = "64498 64497".into();
                } else {
                    copy["default"][primary]["received-routes"] = serde_json::json!({"answer":{}});
                }
                v["default"][backup] = serde_json::json!({"received-routes":copy["default"][primary]["received-routes"]});
            })
        };
        let summary = serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_neighbor":{"ROW_neighbor":[
            {"neighbor-id":primary,"remoteas":"64499","state":"Established"},
            {"neighbor-id":backup,"remoteas":"64498","state":"Established"}
        ]}}]}});
        tables.entry("n1".into()).or_default().insert(
            rsim_ingest::bgp::SESSIONS.into(),
            Section::Fresh(summary.to_string().into_bytes(), "n1/bgp_sessions".into()),
        );
        let snapshot = assemble_with(devices.clone(), &tables);
        assert_eq!(
            row(&snapshot, "n1", prefix).0,
            Category::Seeded,
            "{availability} {:?}",
            gaps(&snapshot)
        );
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
        let fallback = match availability {
            "sessions" => Expect::Missing,
            "empty" => Expect::Default,
            _ => Expect::Via(backup),
        };
        let mut cases = vec![
            (vec![withdraw], fallback),
            (vec![down], fallback),
            (vec![down, down_backup], Expect::Default),
        ];
        if availability == "known" {
            cases.push((vec![withdraw, remove_backup], Expect::Default));
        } else {
            cases.push((vec![withdraw, inject], Expect::Via(backup)));
            cases.push((vec![down, inject], Expect::Via(backup)));
        }
        // Removing the layers must restore the observed primary without
        // retaining an injected backup or the previous shutdown.
        cases.push((vec![], Expect::Via(primary)));
        for (changes, expected) in cases {
            let layers: Vec<_> = changes
                .iter()
                .map(|line| Layer::parse(line).unwrap())
                .collect();
            let full =
                estate::assemble_scenario(devices.clone(), &tables, &BTreeMap::new(), &layers)
                    .unwrap();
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
            let run = |e: Estate| {
                let t = e.builder.build().unwrap();
                let packet = |dst: &str| {
                    let h = Header::request(ip("192.0.2.7"), ip(dst), PROTO_TCP)
                        .with_src_port(40000)
                        .with_dst_port(443);
                    let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
                    Executor::new(&t).run(&q).unwrap()
                };
                let a = packet("198.51.100.130");
                assert_eq!(a.branch_count(), 1);
                let branch = a.branches().next().unwrap();
                let step = branch
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "n1/route")
                    .unwrap();
                let detail = &step.reason.detail;
                let correct = match expected {
                    Expect::Via(hop) => {
                        detail.contains(&format!("via {hop}"))
                            && matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(hop))
                    }
                    Expect::Missing => {
                        detail.contains("alternatives not collected")
                            && detail.contains(backup)
                            && matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::NotCollected)
                    }
                    Expect::Default => {
                        detail.contains("0.0.0.0/0") && branch.verdict.kind() == VerdictKind::Drop
                    }
                };
                assert!(
                    correct,
                    "{availability} {changes:?} {expected:?} {detail} {:?}",
                    branch.verdict
                );
                assert!(a.reply_of(0).is_none());
                let control = packet("198.51.100.10");
                assert_eq!(control.verdict().unwrap().kind(), VerdictKind::Drop);
                (a, control)
            };
            let (a, c) = run(full);
            let (b, d) = run(held);
            delta::same_path(&a, &b);
            delta::same_path(&c, &d);
        }
    }
}

#[test]
fn transport_hop_change_expires_only_the_observed_multihop_proof() {
    use rsim_core::{ReasonCode, Verdict, VerdictKind};
    // Keep both gateways on the same subnet. Installing a /32 through a
    // third router adds a forwarding hop without changing the local address.
    let prefix = "198.51.100.128/25";
    let config = fixture("n1-config.txt")
        .replace("203.0.113.1/30", "203.0.113.1/29")
        .replace(
            "    description isp",
            "    description isp\n    ebgp-multihop 5",
        );
    let inputs = || {
        let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
        let Input::Nxos { collected, .. } = &mut devices[0] else {
            unreachable!()
        };
        collected
            .routes
            .iter_mut()
            .find(|r| r.prefix == "203.0.113.0/30")
            .unwrap()
            .prefix = "203.0.113.0/29".into();
        devices
    };
    let mut tables = n1_tables(&[]);
    let summary = serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_neighbor":{"ROW_neighbor":[
        {"neighbor-id":"203.0.113.2","remoteas":"64499","state":"Established"},
        {"neighbor-id":"198.51.100.2","remoteas":"64502","state":"Established"}
    ]}}]}});
    tables.get_mut("n1").unwrap().insert(
        rsim_ingest::bgp::SESSIONS.into(),
        Section::Fresh(summary.to_string().into_bytes(), "n1/bgp_sessions".into()),
    );
    let snapshot = assemble_with(inputs(), &tables);
    assert!(installed(&snapshot, "n1").contains(&prefix.to_string()));
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(inputs(), &tables, &twin).unwrap();
    let hashes = BTreeMap::from([(
        ("n1".to_string(), "config".to_string()),
        "original".to_string(),
    )]);
    for (constraint, detour) in [
        ("ebgp-multihop 5", true),
        ("ttl-security hops 1", true),
        ("ttl-security hops 1", false),
        ("ebgp-multihop 5", false),
    ] {
        let mut text = config.replace("ebgp-multihop 5", constraint);
        if detour {
            text = text.replace(
                "feature bgp",
                "feature bgp\nip route 203.0.113.2/32 203.0.113.3",
            );
        }
        let mut layers = Vec::new();
        if text != config {
            layers.push(Layer::Source(SourcePatch::ReplaceSection {
                device: "n1".into(),
                section: "config".into(),
                base_blob_hash: "original".into(),
                text,
            }));
        }
        let full = estate::assemble_scenario(inputs(), &tables, &hashes, &layers).unwrap();
        let held = estate::assemble_scenario_on(&base, &twin, inputs(), &tables, &hashes, &layers)
            .unwrap();
        delta::same(&full, &held, &twin);
        let run = |e: Estate| {
            assert_eq!(
                gaps(&e).iter().any(|g| g.contains(constraint)),
                !layers.is_empty(),
                "{constraint} {detour} {:?}",
                gaps(&e)
            );
            let t = e.builder.build().unwrap();
            let packet = |dst: &str| {
                let h = Header::request(ip("203.0.113.70"), ip(dst), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
                Executor::new(&t).run(&q).unwrap()
            };
            let peer = packet("203.0.113.2");
            let hop = if detour { "203.0.113.3" } else { "203.0.113.2" };
            assert!(
                matches!(peer.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::IncompleteTable && r.detail.contains(hop)),
                "{constraint} {detour} {peer:?}"
            );
            let answer = packet("198.51.100.130");
            assert_eq!(answer.branch_count(), 1);
            let branch = answer.branches().next().unwrap();
            let route = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "n1/route")
                .unwrap();
            if layers.is_empty() {
                assert!(route.reason.detail.contains("via 203.0.113.2"), "{route:?}");
                assert!(
                    matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(hop))
                );
            } else {
                assert_eq!(branch.verdict.kind(), VerdictKind::Unknown);
                // For an outside peer that is no longer directly connected,
                // the transport check can independently block selection.
                // The TTL restriction must still be in the process gaps.
                let reason = if detour && constraint == "ttl-security hops 1" {
                    "session transport not known: the connected route of the peer is not in the scenario"
                } else {
                    constraint
                };
                assert!(
                    route.reason.detail.contains(reason),
                    "{constraint} {detour} {route:?}"
                );
            }
            assert!(answer.reply_of(0).is_none());
            let control = packet("203.0.113.135");
            assert_eq!(
                control.verdict().unwrap().kind(),
                VerdictKind::Drop,
                "{control:?}"
            );
            (peer, answer, control)
        };
        let (a, b, c) = run(full);
        let (d, e, f) = run(held);
        delta::same_path(&a, &d);
        delta::same_path(&b, &e);
        delta::same_path(&c, &f);
    }
}

#[test]
fn vyos_history_must_not_win_as_a_valid_nonbest_backup() {
    use rsim_core::{ReasonCode, Verdict};
    use serde_json::json;
    let prefix = "198.51.100.128/25";
    let config = json!({
        "interfaces":{"ethernet":{"eth0":{"address":["203.0.113.1/29"]},"eth1":{"address":["192.0.2.1/24"]}}},
        "protocols":{"bgp":{
            "system-as":"64501","parameters":{"router-id":"192.0.2.1"},
            "neighbor":{
                "203.0.113.2":{"remote-as":"64499","address-family":{"ipv4-unicast":{}}},
                "203.0.113.3":{"remote-as":"64498","address-family":{"ipv4-unicast":{}}}
            }
        }}
    });
    let rows = [
        ("203.0.113.0/29", "connected", None, "eth0"),
        ("192.0.2.0/24", "connected", None, "eth1"),
        (prefix, "bgp", Some("203.0.113.2"), "eth0"),
    ];
    let devices = vec![Input::Vyos {
        name: "v".into(),
        file: "v/config".into(),
        config: config.to_string().into_bytes(),
        collected: Collected {
            routes: rows
                .into_iter()
                .enumerate()
                .map(|(i, (prefix, protocol, hop, interface))| RouteRow {
                    vrf: "default".into(),
                    prefix: prefix.into(),
                    protocol: protocol.into(),
                    selected: true,
                    next_hop: hop.map(Into::into),
                    interface: Some(interface.into()),
                    kind: None,
                    active: None,
                    span: row_span("v", "routes", "b1", i as u64),
                    distance: None,
                    metric: None,
                })
                .collect(),
            ..Collected::default()
        },
    }];
    let layers = [Layer::parse("session-down bgp v default 203.0.113.2").unwrap()];
    let flags = ["valid", "history", "removed", "damped", "invalid", "stale"];
    for (received, partial, sibling) in [
        (false, false, None),
        (true, false, None),
        (true, true, None),
        (true, true, Some(0)),
        (true, true, Some(1)),
    ] {
        for &flag in if sibling.is_some() {
            &flags[..1]
        } else {
            &flags[..]
        } {
            let path = |hop: &str, asn: &str, pref: u32| {
                json!({
                    "path":asn,"origin":"IGP","nexthops":[{"ip":hop}],"locPrf":pref,"metric":0,"weight":0,"community":{"string":"64496:1"}
                })
            };
            let mut primary = path("203.0.113.2", "64499", 150);
            primary["valid"] = true.into();
            primary["bestpath"] = true.into();
            let mut backup = path("203.0.113.3", "64498", 100);
            if flag == "invalid" {
                backup["valid"] = false.into();
            } else {
                backup[flag] = true.into();
            }
            let mut data = json!({"default":{
                "203.0.113.2":{"routes":{"answer":{"numRoutes":1,"routes":{(prefix):[primary]}}}},
                "203.0.113.3":{"routes":{"answer":{"numRoutes":1,"routes":{(prefix):[backup]}}}}
            }});
            if received {
                // The pre-policy route carries no local eligibility flags.
                // A complete received table cannot annul a later restriction.
                data["default"]["203.0.113.3"]["received-routes"] = json!({"answer":{"receivedRoutes":{(prefix):{
                "network":prefix,"nextHop":"203.0.113.3","metric":0,"weight":0,
                "path":"64498","origin":"IGP","community":{"string":"64496:1"}
            }},"totalPrefixCounter":1}});
            }
            if partial {
                let accepted = &mut data["default"]["203.0.113.3"]["routes"]["answer"];
                accepted["numRoutes"] = 2.into();
                accepted["routes"]["198.51.100.0/26"] = json!([{"nexthops":[]}]);
                if let Some(at) = sibling {
                    let mut damped = path("203.0.113.3", "64498", 100);
                    damped["damped"] = true.into();
                    accepted["routes"][prefix]
                        .as_array_mut()
                        .unwrap()
                        .insert(at, damped);
                }
            }
            let tables = BTreeMap::from([(
                "v".into(),
                BTreeMap::from([(
                    rsim_ingest::bgp_routes::ROUTES.into(),
                    Section::Fresh(data.to_string().into_bytes(), "v/bgp_routes".into()),
                )]),
            )]);
            let snapshot = assemble_with(devices.clone(), &tables);
            if partial {
                assert!(
                    snapshot.bgp_coverage["v"]
                        .commands
                        .iter()
                        .any(|c| c.peer == ip("203.0.113.3")
                            && c.direction == rsim_ingest::bgp_routes::Direction::Accepted
                            && c.outcome == rsim_ingest::bgp::Outcome::Partial)
                );
            }
            assert!(
                installed(&snapshot, "v").contains(&prefix.to_string()),
                "{flag} {:?}",
                gaps(&snapshot)
            );
            let twin = snapshot.builder.build().unwrap();
            let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
            let full =
                estate::assemble_scenario(devices.clone(), &tables, &BTreeMap::new(), &layers)
                    .unwrap();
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
            let run = |e: Estate| {
                let t = e.builder.build().unwrap();
                let h = Header::request(ip("192.0.2.7"), ip("198.51.100.130"), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443)
                    .with_tcp_flags(0x02);
                let q = Query::path(&t, &h).with_ingress("v", "eth1");
                let answer = Executor::new(&t).run(&q).unwrap();
                assert!(answer.branch_count() > 0);
                for (index, branch) in answer.branches().enumerate() {
                    let route = branch
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "v/route")
                        .unwrap_or_else(|| panic!("{flag} {index} {answer:?}"));
                    assert_eq!(
                        route.reason.detail.contains("via 203.0.113.3"),
                        flag == "valid",
                        "{flag} {route:?}"
                    );
                    if flag == "valid" {
                        assert!(
                            matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains("203.0.113.3")),
                            "{:?}",
                            branch.verdict
                        );
                    } else {
                        assert!(
                            matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains("203.0.113.3") && r.detail.contains(flag)),
                            "{flag} {received} {:?}",
                            branch.verdict
                        );
                        let witness = rsim_core::SourceSpan::row(
                            "v/bgp_routes",
                            // The malformed prefix sorts before the backup.
                            if partial {
                                4
                            } else if received {
                                3
                            } else {
                                2
                            },
                        );
                        assert!(
                            route.provenance.contains(&witness),
                            "{flag} {received} {:?}",
                            route.provenance
                        );
                    }
                    assert!(answer.reply_of(index).is_none());
                }
                answer
            };
            delta::same_path(&run(full), &run(held));
        }
    }
}

#[test]
fn prefix_limit_unknown_action_survives_threshold_crossings_and_is_reversible() {
    use rsim_core::{ReasonCode, Verdict, VerdictKind};
    let tables =
        n1_section(|v| received_rows(v).retain(|row| row["ipprefix"] == "198.51.100.128/25"));
    let cfg = fixture("n1-config.txt");
    let hashes = BTreeMap::from([(("n1".into(), "config".into()), "original".into())]);
    let snapshot = assemble_with(inputs(), &tables);
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(inputs(), &tables, &twin).unwrap();
    // One, two and three permitted prefixes from this peer. The collected
    // table does not say which counter the device applies or how long a
    // previous shutdown would last. A restart is not a request to wait.
    let offers = [
        "external-route inject n1 default 203.0.113.2 198.51.100.192/26 as-path 64499,64511",
        "external-route inject n1 default 203.0.113.2 198.51.100.224/27 as-path 64499,64512",
    ];
    for option in [
        "maximum-prefix 2 50",
        "maximum-prefix 2 50 warning-only",
        "maximum-prefix 2 50 restart 5",
        "",
    ] {
        for count in 1..=3 {
            let mut layers = Vec::new();
            if !option.is_empty() {
                layers.push(Layer::Source(SourcePatch::ReplaceSection {
                    device: "n1".into(),
                    section: "config".into(),
                    base_blob_hash: "original".into(),
                    text: cfg.replace(
                        "      route-map FROM-ISP in",
                        &format!("      route-map FROM-ISP in\n      {option}"),
                    ),
                }));
            }
            layers.extend(
                offers
                    .iter()
                    .take(count - 1)
                    .map(|s| Layer::parse(s).unwrap()),
            );
            let full = estate::assemble_scenario(inputs(), &tables, &hashes, &layers).unwrap();
            let held =
                estate::assemble_scenario_on(&base, &twin, inputs(), &tables, &hashes, &layers)
                    .unwrap();
            delta::same(&full, &held, &twin);
            let run = |e: Estate| {
                assert_eq!(
                    gaps(&e).iter().any(|g| g.contains("maximum-prefix")),
                    !option.is_empty() && !option.ends_with("warning-only"),
                    "{option} {count} {:?}",
                    gaps(&e)
                );
                let t = e.builder.build().unwrap();
                let packet = |dst: &str| {
                    let h = Header::request(ip("203.0.113.70"), ip(dst), PROTO_TCP)
                        .with_src_port(40000)
                        .with_dst_port(443);
                    let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
                    Executor::new(&t).run(&q).unwrap()
                };
                let control = packet("203.0.113.135");
                assert_eq!(control.verdict().unwrap().kind(), VerdictKind::Drop);
                let mut answers = vec![control];
                for (destination, prefix) in [
                    ("198.51.100.130", "198.51.100.128/25"),
                    ("198.51.100.200", "198.51.100.192/26"),
                    ("198.51.100.230", "198.51.100.224/27"),
                ]
                .into_iter()
                .take(count)
                {
                    let answer = packet(destination);
                    assert_eq!(answer.branch_count(), 1);
                    let branch = answer.branches().next().unwrap();
                    let route = branch
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "n1/route")
                        .unwrap();
                    assert!(
                        route.reason.detail.contains(prefix),
                        "{option} {count} {destination} {:?}",
                        route.reason
                    );
                    if option.is_empty() || option.ends_with("warning-only") {
                        assert!(
                            route.reason.detail.contains("via 203.0.113.2"),
                            "{count} {:?}",
                            route.reason
                        );
                        assert!(
                            matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains("203.0.113.2"))
                        );
                    } else {
                        assert!(
                            route.reason.detail.contains(option),
                            "{option} {count} {:?}",
                            route.reason
                        );
                        assert_eq!(branch.verdict.kind(), VerdictKind::Unknown);
                    }
                    assert!(answer.reply_of(0).is_none());
                    answers.push(answer);
                }
                answers
            };
            let a = run(full);
            let b = run(held);
            assert_eq!(a.len(), b.len());
            for (fresh, cached) in a.iter().zip(&b) {
                delta::same_answer(fresh, cached);
            }
        }
    }
}

#[test]
fn a_current_received_sibling_survives_a_history_row_in_either_order() {
    use rsim_core::{ReasonCode, Verdict};
    let prefix = "198.51.100.128/25";
    let backup = "203.0.113.3";
    let config = fixture("n1-config.txt").replace("203.0.113.1/30", "203.0.113.1/29")
        + "  neighbor 203.0.113.3\n    remote-as 64498\n    address-family ipv4 unicast\n";
    let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    collected
        .routes
        .iter_mut()
        .find(|r| r.prefix == "203.0.113.0/30")
        .unwrap()
        .prefix = "203.0.113.0/29".into();
    let layers = [
        Layer::parse("external-route withdraw n1 default 203.0.113.2 198.51.100.128/25").unwrap(),
    ];
    for history_first in [false, true] {
        let tables = n1_section(|v| {
            let mut other = v.clone();
            let rows = received_rows(&mut other);
            rows.retain(|r| r["ipprefix"] == prefix);
            let paths = rows[0]["TABLE_path"]["ROW_path"].as_array_mut().unwrap();
            let current = &mut paths[0];
            current["pathvalid"] = true.into();
            current["ipnexthop"] = backup.into();
            current["aspath"] = "64498 64497".into();
            let mut old = current.clone();
            old["pathnr"] = "1".into();
            old["pathvalid"] = false.into();
            old["pathhistory"] = true.into();
            old["aspath"] = "64498".into();
            paths.push(old);
            if history_first {
                paths.reverse();
            }
            v["default"][backup] = serde_json::json!({"received-routes":other["default"]["203.0.113.2"]["received-routes"]});
        });
        let snapshot = assemble_with(devices.clone(), &tables);
        assert_eq!(
            row(&snapshot, "n1", prefix).0,
            Category::Seeded,
            "{history_first} {:?}",
            gaps(&snapshot)
        );
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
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
        let run = |e: Estate| {
            let b = e.bgp_routing.as_ref().unwrap();
            let candidates: Vec<_> = b
                .input
                .seeds
                .iter()
                .filter(|s| s.device == "n1" && s.neighbor == ip(backup))
                .collect();
            assert_eq!(candidates.len(), 1, "{history_first} {candidates:?}");
            let current = candidates[0];
            assert!(current.received);
            assert_eq!(current.path.as_path.to_string(), "64498 64497");
            let witness =
                rsim_core::SourceSpan::row("n1/bgp_routes", if history_first { 5 } else { 4 });
            assert!(
                current.path.spans.contains(&witness),
                "{history_first} {:?}",
                current.path.spans
            );
            let t = e.builder.build().unwrap();
            let h = Header::request(ip("203.0.113.70"), ip("198.51.100.130"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
            let answer = Executor::new(&t).run(&q).unwrap();
            assert_eq!(answer.branch_count(), 1);
            let branch = answer.branches().next().unwrap();
            let route = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "n1/route")
                .unwrap();
            assert!(
                route.reason.detail.contains("via 203.0.113.3"),
                "{history_first} {:?}",
                route.reason
            );
            assert!(
                route.provenance.contains(&witness),
                "{history_first} {:?}",
                route.provenance
            );
            assert!(
                matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(backup))
            );
            assert!(answer.reply_of(0).is_none());
            answer
        };
        delta::same_path(&run(full), &run(held));
    }
}

#[test]
fn ebgp_import_policy_defaults_and_overrides_reach_the_packet_in_each_profile() {
    use rsim_core::{ReasonCode, Verdict};
    use serde_json::json;
    let prefix = "198.51.100.128/25";
    let next = "203.0.113.2";
    // No version section is present. The baseline has an explicit permit
    // and a collected BGP route. Only the import policy changes.
    for (vendor, wan, lan, default_permit) in [
        ("iosxe", "GigabitEthernet1", "GigabitEthernet2", true),
        (
            "iosxr",
            "GigabitEthernet0/0/0/0",
            "GigabitEthernet0/0/0/1",
            false,
        ),
        ("nxos", "Ethernet1/2", "Ethernet1/3", true),
        ("vyos", "eth0", "eth1", true),
    ] {
        let config = |mode: &str| {
            let rule = if mode == "deny" { "deny" } else { "permit" };
            let attached = matches!(mode, "deny" | "permit" | "required-permit");
            match vendor {
                "iosxe" => {
                    let import = if attached {
                        " neighbor 203.0.113.2 route-map FROM-ISP in\n"
                    } else {
                        ""
                    };
                    format!(
                        "hostname edge
interface {wan}
 ip address 203.0.113.1 255.255.255.252
!
interface {lan}
 ip address 192.0.2.1 255.255.255.0
!
route-map FROM-ISP {rule} 10
!
router bgp 64501
 bgp router-id 192.0.2.1
 neighbor 203.0.113.2 remote-as 64499
{import}!
end
"
                    )
                }
                "iosxr" => {
                    let disposition = if mode == "deny" { "drop" } else { "pass" };
                    let import = if attached {
                        "   route-policy FROM-ISP in\n"
                    } else {
                        ""
                    };
                    format!(
                        "hostname edge
interface {wan}
 ipv4 address 203.0.113.1 255.255.255.252
!
interface {lan}
 ipv4 address 192.0.2.1 255.255.255.0
!
route-policy FROM-ISP
  {disposition}
end-policy
!
router bgp 64501
 bgp router-id 192.0.2.1
 address-family ipv4 unicast
 !
 neighbor 203.0.113.2
  remote-as 64499
  address-family ipv4 unicast
{import}  !
 !
!
end
"
                    )
                }
                "nxos" => {
                    let import = if attached {
                        "      route-map FROM-ISP in\n"
                    } else {
                        ""
                    };
                    format!(
                        "hostname edge
feature bgp
interface {wan}
  no switchport
  ip address 203.0.113.1/30
  no shutdown
interface {lan}
  no switchport
  ip address 192.0.2.1/24
  no shutdown
route-map FROM-ISP {rule} 10
router bgp 64501
  router-id 192.0.2.1
  address-family ipv4 unicast
  neighbor 203.0.113.2
    remote-as 64499
    address-family ipv4 unicast
{import}"
                    )
                }
                _ => {
                    let mut v = json!({
                        "interfaces":{"ethernet":{"eth0":{"address":["203.0.113.1/30"]},"eth1":{"address":["192.0.2.1/24"]}}},
                        "policy":{"route-map":{"FROM-ISP":{"rule":{"10":{"action":rule}}}}},
                        "protocols":{"bgp":{
                            "system-as":"64501","parameters":{"router-id":"192.0.2.1"},
                            "neighbor":{"203.0.113.2":{"remote-as":"64499","address-family":{"ipv4-unicast":{}}}}
                        }}
                    });
                    let bgp = &mut v["protocols"]["bgp"];
                    if attached {
                        bgp["neighbor"][next]["address-family"]["ipv4-unicast"]["route-map"] =
                            json!({"import":"FROM-ISP"});
                    }
                    if mode.starts_with("required") {
                        bgp["parameters"]["ebgp-requires-policy"] = json!({});
                    }
                    v.to_string()
                }
            }
        };
        let name = String::from("edge");
        let file = String::from("edge/config");
        let original = config("permit").into_bytes();
        let data = |connected: &str, bgp: &str| Collected {
            routes: [
                ("203.0.113.0/30", connected, None, wan),
                ("192.0.2.0/24", connected, None, lan),
                (prefix, bgp, Some(next), wan),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, (prefix, protocol, hop, interface))| RouteRow {
                vrf: "default".into(),
                prefix: prefix.into(),
                protocol: protocol.into(),
                selected: true,
                next_hop: hop.map(Into::into),
                interface: Some(interface.into()),
                kind: None,
                active: None,
                span: row_span("edge", "routes", "b1", i as u64),
                distance: None,
                metric: None,
            })
            .collect(),
            ..Collected::default()
        };
        let rib = |s: String| BTreeMap::from([("rib".into(), (s.into_bytes(), "edge/rib".into()))]);
        let devices = vec![match vendor {
            "iosxe" => Input::Iosxe {
                name,
                file,
                config: original,
                collected: Collected::default(),
                sections: rib(format!(
                    "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP

Gateway of last resort is not set

C    203.0.113.0/30 is directly connected, {wan}
L    203.0.113.1/32 is directly connected, {wan}
C    192.0.2.0/24 is directly connected, {lan}
L    192.0.2.1/32 is directly connected, {lan}
B    198.51.100.128/25 [20/0] via 203.0.113.2, 1d00h
"
                )),
            },
            "iosxr" => Input::Iosxr {
                name,
                file,
                config: original,
                collected: Collected::default(),
                sections: rib(format!(
                    "Tue Nov 17 10:00:02.000 UTC

VRF: default

Gateway of last resort is not set

C    203.0.113.0/30 is directly connected, 1d00h, {wan}
L    203.0.113.1/32 is directly connected, 1d00h, {wan}
C    192.0.2.0/24 is directly connected, 1d00h, {lan}
L    192.0.2.1/32 is directly connected, 1d00h, {lan}
B    198.51.100.128/25 [20/0] via 203.0.113.2, 1d00h
"
                )),
            },
            "nxos" => Input::Nxos {
                name,
                file,
                config: original,
                collected: data("direct", "bgp-64501"),
                sections: BTreeMap::new(),
            },
            _ => Input::Vyos {
                name,
                file,
                config: original,
                collected: data("connected", "bgp"),
            },
        }];
        let table = match vendor {
            "iosxe" => format!(
                "NEIGHBOR: default 203.0.113.2 received-routes
     Network          Next Hop            Metric LocPrf Weight Path
 *   {prefix}
                      {next:<20}{:>6}{:>14} 64499 i
Total number of prefixes 1
",
                0, 0
            ),
            "iosxr" => format!(
                "NEIGHBOR: default 203.0.113.2 received-routes
   Network            Next Hop            Metric LocPrf Weight Path
*  {prefix:<19}{next:<20}{:>6}{:>14} 64499 i
Processed 1 prefix, 1 path
",
                0, 0
            ),
            "nxos" => {
                let mut v: serde_json::Value =
                    serde_json::from_str(&fixture("n1-routes.json")).unwrap();
                received_rows(&mut v).retain(|row| row["ipprefix"] == prefix);
                v["default"][next]
                    .as_object_mut()
                    .unwrap()
                    .retain(|k, _| k == "received-routes");
                v.to_string()
            }
            _ => {
                json!({"default":{(next):{"received-routes":{"answer":{"receivedRoutes":{(prefix):{
                "network":prefix,"nextHop":next,"metric":0,"weight":0,
                "path":"64499","origin":"IGP"
            }},"totalPrefixCounter":1}}}}})
                .to_string()
            }
        };
        let tables = BTreeMap::from([(
            "edge".into(),
            BTreeMap::from([(
                rsim_ingest::bgp_routes::ROUTES.into(),
                Section::Fresh(table.into_bytes(), "edge/bgp_routes".into()),
            )]),
        )]);
        let snapshot = assemble_with(devices.clone(), &tables);
        assert!(
            snapshot
                .bgp_routing
                .as_ref()
                .unwrap()
                .input
                .seeds
                .iter()
                .any(|s| s.received && s.neighbor == ip(next)),
            "{vendor} {:?} {:?} {:?}",
            gaps(&snapshot),
            snapshot.bgp_coverage,
            snapshot.notes
        );
        assert_eq!(
            row(&snapshot, "edge", prefix).0,
            Category::Seeded,
            "{vendor} {:?}",
            gaps(&snapshot)
        );
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
        let hashes = BTreeMap::from([(("edge".into(), "config".into()), "original".into())]);
        let mut cases = vec![
            ("default", default_permit),
            ("deny", false),
            ("permit", true),
        ];
        if vendor == "vyos" {
            cases.extend([("required", false), ("required-permit", true)]);
        }
        for (mode, permit) in cases {
            let layers = [Layer::Source(SourcePatch::ReplaceSection {
                device: "edge".into(),
                section: "config".into(),
                base_blob_hash: "original".into(),
                text: config(mode),
            })];
            let full =
                estate::assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
            let held = estate::assemble_scenario_on(
                &base,
                &twin,
                devices.clone(),
                &tables,
                &hashes,
                &layers,
            )
            .unwrap();
            delta::same(&full, &held, &twin);
            let run = |e: Estate| {
                assert_eq!(
                    installed(&e, "edge").contains(&prefix.to_string()),
                    permit,
                    "{vendor} {mode} {:?}",
                    gaps(&e)
                );
                let t = e.builder.build().unwrap();
                let h = Header::request(ip("192.0.2.7"), ip("198.51.100.130"), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443)
                    .with_tcp_flags(0x02);
                let q = Query::path(&t, &h).with_ingress("edge", lan);
                let answer = Executor::new(&t).run(&q).unwrap();
                assert!(answer.branch_count() > 0);
                for (i, b) in answer.branches().enumerate() {
                    let route = b
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "edge/route")
                        .unwrap();
                    if permit {
                        assert!(
                            route.reason.detail.contains("via 203.0.113.2"),
                            "{vendor} {mode} {:?}",
                            route.reason
                        );
                        assert!(
                            matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(next)),
                            "{vendor} {mode} {:?}",
                            b.verdict
                        );
                    } else {
                        assert!(
                            matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::NoRoute),
                            "{vendor} {mode} {:?}",
                            b.verdict
                        );
                    }
                    assert!(answer.reply_of(i).is_none());
                }
                answer
            };
            delta::same_path(&run(full), &run(held));
        }
    }
}

#[test]
fn vyos_profile_controls_med_groups_before_router_id_and_forwarding() {
    use rsim_core::{ReasonCode, Verdict};
    use rsim_routing::bgp::{RouteKey, RouteState};
    use serde_json::json;
    // A beats B on MED in AS 64499. B beats C on router ID, and C beats
    // A on router ID. Grouping by AS before comparing IDs leaves C.
    let prefix = "198.51.100.128/25";
    let key = RouteKey::unicast(prefix.parse().unwrap());
    let mut config = json!({
        "system":{"frr":{"profile":"datacenter"}},
        "interfaces":{"ethernet":{"eth0":{"address":["203.0.113.1/29"]},"eth1":{"address":["192.0.2.1/24"]}}},
        "protocols":{"bgp":{
            "system-as":"64501","parameters":{"router-id":"192.0.2.10","bestpath":{"compare-routerid":{}}},
            "address-family":{"ipv4-unicast":{"maximum-paths":{"ebgp":"1"}}},
            "neighbor":{}
        }}
    });
    let record =
        |name: &str, index: u64, prefix: &str, protocol: &str, hop: Option<&str>, iface: &str| {
            RouteRow {
                vrf: "default".into(),
                prefix: prefix.into(),
                protocol: protocol.into(),
                selected: true,
                next_hop: hop.map(Into::into),
                interface: Some(iface.into()),
                kind: None,
                active: None,
                span: row_span(name, "routes", "b1", index),
                distance: None,
                metric: None,
            }
        };
    let mut devices = Vec::new();
    for (name, address, id, asn, med) in [
        ("a", 2, 3, 64499, 10),
        ("b", 3, 1, 64499, 20),
        ("c", 4, 2, 64498, 5),
    ] {
        let peer = format!("203.0.113.{address}");
        config["protocols"]["bgp"]["neighbor"][&peer] =
            json!({"remote-as":asn.to_string(),"address-family":{"ipv4-unicast":{}}});
        let nxos = format!(
            "hostname {name}
feature bgp
interface Ethernet1/1
  no switchport
  ip address {peer}/29
  no shutdown
ip route {prefix} Null0
route-map SEND permit 10
  set metric {med}
router bgp {asn}
  router-id 192.0.2.{id}
  address-family ipv4 unicast
    network {prefix}
  neighbor 203.0.113.1
    remote-as 64501
    address-family ipv4 unicast
      route-map SEND out
"
        );
        devices.push(Input::Nxos {
            name: name.into(),
            file: format!("{name}/config"),
            config: nxos.into_bytes(),
            sections: BTreeMap::new(),
            collected: Collected {
                routes: vec![
                    record(name, 0, "203.0.113.0/29", "direct", None, "Ethernet1/1"),
                    record(name, 1, prefix, "static", None, "Null0"),
                ],
                ..Collected::default()
            },
        });
    }
    devices.push(Input::Vyos {
        name: "edge".into(),
        file: "edge/config".into(),
        config: config.to_string().into_bytes(),
        collected: Collected {
            routes: vec![
                record("edge", 0, "203.0.113.0/29", "connected", None, "eth0"),
                record("edge", 1, "192.0.2.0/24", "connected", None, "eth1"),
                record("edge", 2, prefix, "bgp", Some("203.0.113.4"), "eth0"),
            ],
            ..Collected::default()
        },
    });
    let tables = BTreeMap::new();
    let hashes = BTreeMap::from([(("edge".into(), "config".into()), "original".into())]);
    let snapshot = assemble_with(devices.clone(), &tables);
    assert_eq!(
        row(&snapshot, "edge", prefix).0,
        Category::Match,
        "{:?}",
        gaps(&snapshot)
    );
    let mut swapped = devices.clone();
    for d in &mut swapped {
        if let Input::Vyos { collected, .. } = d {
            collected.routes[2].next_hop = Some("203.0.113.2".into());
        }
        if let Input::Nxos { name, config, .. } = d {
            let new = match name.as_str() {
                "a" => 1,
                "b" => 3,
                _ => 2,
            };
            let text = String::from_utf8(config.clone()).unwrap();
            *config = text
                .lines()
                .map(|line| {
                    if line.starts_with("  router-id ") {
                        format!("  router-id 192.0.2.{new}")
                    } else {
                        line.into()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
                .into_bytes();
        }
    }
    let reordered = assemble_with(swapped, &tables);
    assert_eq!(row(&reordered, "edge", prefix).2, ["203.0.113.2@eth0"]);
    let reverse_twin = reordered.builder.build().unwrap();
    let tcp = Header::request(ip("192.0.2.7"), ip("198.51.100.130"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    let packet = Executor::new(&reverse_twin)
        .run(&Query::path(&reverse_twin, &tcp).with_ingress("edge", "eth1"))
        .unwrap();
    assert_eq!(packet.branch_count(), 1);
    let reverse = packet.branches().next().unwrap();
    assert!(
        matches!(reverse.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable&&r.detail.contains("203.0.113.2")),
        "{:?}",
        reverse.verdict
    );
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    for (profile, explicit) in [
        ("traditional", false),
        ("traditional", true),
        ("datacenter", false),
    ] {
        let mut v = config.clone();
        v["system"]["frr"]["profile"] = json!(profile);
        if explicit {
            v["protocols"]["bgp"]["parameters"]["deterministic-med"] = json!({});
        }
        let layers = [Layer::Source(SourcePatch::ReplaceSection {
            device: "edge".into(),
            section: "config".into(),
            base_blob_hash: "original".into(),
            text: v.to_string(),
        })];
        let full = estate::assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, devices.clone(), &tables, &hashes, &layers)
                .unwrap();
        delta::same(&full, &held, &twin);
        let run = |e: Estate| {
            let b = e.bgp_routing.as_ref().unwrap();
            let process = b
                .input
                .processes
                .iter()
                .find(|p| p.device == "edge")
                .unwrap();
            let det = profile == "datacenter" || explicit;
            assert_eq!(
                process
                    .profile()
                    .unwrap()
                    .deterministic_med(&process.options),
                det
            );
            let result = b.result.as_deref().unwrap().as_ref().unwrap();
            let state = result.routes.route("edge", "default", &key).unwrap();
            if det {
                assert!(
                    matches!(&*state,RouteState::Selected(s) if s.best.peer.address==Some(ip("203.0.113.4")) && s.best.med==Some(5)),
                    "{profile} {explicit} {state:?}"
                );
            } else {
                assert!(matches!(&*state, RouteState::Unknown(_)), "{state:?}");
            }
            let t = e.builder.build().unwrap();
            let h = Header::request(ip("192.0.2.7"), ip("198.51.100.130"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443)
                .with_tcp_flags(0x02);
            let q = Query::path(&t, &h).with_ingress("edge", "eth1");
            let answer = Executor::new(&t).run(&q).unwrap();
            assert_eq!(answer.branch_count(), 1);
            for (i, b) in answer.branches().enumerate() {
                let route = b
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "edge/route")
                    .unwrap();
                if det {
                    assert!(
                        route.reason.detail.contains("via 203.0.113.4"),
                        "{:?}",
                        route.reason
                    );
                    assert!(
                        matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains("203.0.113.4")),
                        "{:?}",
                        b.verdict
                    );
                } else {
                    assert!(
                        !route.reason.detail.contains("via 203.0.113."),
                        "{:?}",
                        route.reason
                    );
                    assert!(
                        matches!(b.verdict, Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable&&r.detail.contains("multiple stable outcomes: 3 outcomes")),
                        "{:?}",
                        b.verdict
                    );
                }
                assert!(answer.reply_of(i).is_none());
            }
            answer
        };
        delta::same_path(&run(full), &run(held));
    }
}

#[test]
fn vyos_on_match_next_filters_external_routes_on_a_held_and_fresh_twin() {
    use serde_json::json;

    let config = json!({
        "interfaces": {"ethernet": {
            "eth0": {"address": ["203.0.113.1/30"]},
            "eth1": {"address": ["198.51.100.1/24"]}
        }},
        "policy": {
            "prefix-list": {"ALLOWED": {"rule": {"10": {
                "action": "permit", "prefix": "192.0.2.128/25"
            }}}},
            "route-map": {"FROM": {"rule": {
                "10": {"action": "permit", "set": {"local-preference": "200"},
                       "on-match": {"next": {}}},
                "20": {"action": "permit", "match": {"ip": {"address": {"prefix-list": "ALLOWED"}}}}
            }}}
        },
        "protocols": {"bgp": {
            "system-as": "64501", "parameters": {"router-id": "198.51.100.1"},
            "neighbor": {"203.0.113.2": {
                "remote-as": "64499",
                "address-family": {"ipv4-unicast": {
                    "route-map": {"import": "FROM"},
                    "soft-reconfiguration": {"inbound": {}}
                }}
            }}
        }}
    });
    let routes = [("203.0.113.0/30", "eth0"), ("198.51.100.0/24", "eth1")]
        .into_iter()
        .enumerate()
        .map(|(i, (prefix, interface))| RouteRow {
            vrf: "default".into(),
            prefix: prefix.into(),
            protocol: "connected".into(),
            selected: true,
            next_hop: None,
            interface: Some(interface.into()),
            kind: None,
            active: None,
            span: row_span("v", "routes", "before", i as u64),
            distance: None,
            metric: None,
        })
        .collect();
    let devices = vec![Input::Vyos {
        name: "v".into(),
        file: "v/config".into(),
        config: config.to_string().into_bytes(),
        collected: Collected {
            routes,
            ..Collected::default()
        },
    }];
    // Removing next broadens the import policy. The peer sends no other
    // routes in the base, including routes the old policy would deny.
    let data = json!({"default":{"203.0.113.2":{
        "received-routes":{"answer":{"receivedRoutes":{},"totalPrefixCounter":0}}
    }}});
    let tables = BTreeMap::from([(
        "v".into(),
        BTreeMap::from([(
            rsim_ingest::bgp_routes::ROUTES.into(),
            Section::Fresh(data.to_string().into_bytes(), "v/bgp_routes".into()),
        )]),
    )]);
    let hashes = BTreeMap::from([(("v".into(), "config".into()), "original".into())]);
    let snapshot = assemble_with(devices.clone(), &tables);
    assert!(snapshot.bgp_coverage["v"].commands.iter().any(|c| {
        c.peer == ip("203.0.113.2")
            && c.direction == rsim_ingest::bgp_routes::Direction::Received
            && c.outcome == rsim_ingest::bgp::Outcome::CompleteEmpty
    }));
    assert!(installed(&snapshot, "v").is_empty());
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    let inject = |prefix| {
        Layer::parse(&format!(
            "external-route inject v default 203.0.113.2 {prefix} as-path 64499"
        ))
        .unwrap()
    };
    let first = inject("192.0.2.0/25");
    let other = inject("192.0.2.128/25");
    let mut edited = config;
    edited["policy"]["route-map"]["FROM"]["rule"]["10"]
        .as_object_mut()
        .unwrap()
        .remove("on-match");
    let stop = Layer::Source(SourcePatch::ReplaceSection {
        device: "v".into(),
        section: "config".into(),
        base_blob_hash: "original".into(),
        text: edited.to_string(),
    });
    for (layers, first_ok, other_ok) in [
        (vec![], false, false),
        (vec![first.clone(), other.clone()], false, true),
        (vec![other.clone(), first.clone()], false, true),
        (vec![stop, first.clone(), other.clone()], true, true),
        (vec![first, other], false, true),
        (vec![], false, false),
    ] {
        let full = estate::assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, devices.clone(), &tables, &hashes, &layers)
                .unwrap();
        delta::same(&full, &held, &twin);
        for (result, prefix, host, permitted) in [
            (held, "192.0.2.0/25", "192.0.2.1", first_ok),
            (full, "192.0.2.128/25", "192.0.2.129", other_ok),
        ] {
            let paths = installed(&result, "v");
            assert_eq!(paths.contains(&prefix.to_string()), permitted, "{layers:?}");
            let (detail, _) = lookup(result, "v", "eth1", host);
            if permitted {
                assert!(detail.contains("via 203.0.113.2"), "{layers:?} {detail}");
            } else {
                assert!(detail.contains("no route"), "{layers:?} {detail}");
            }
        }
    }
}

#[test]
fn vyos_graceful_shutdown_after_import_preserves_tags_and_recovers() {
    use rsim_core::{ReasonCode, Verdict};
    use rsim_routing::bgp::{Community, RouteKey, RouteState};
    use serde_json::json;
    let prefix = "198.51.100.128/25";
    let config = json!({
        "policy":{"route-map":{"FROM":{"rule":{"10":{"action":"permit","set":{"local-preference":"200","tag":"42","community":{"none":{}}}}}}}},
        "interfaces":{"ethernet":{"eth0":{"address":["203.0.113.1/29"]},"eth1":{"address":["192.0.2.1/24"]}}},
        "protocols":{"bgp":{
            "system-as":"64501","parameters":{"router-id":"192.0.2.1"},
            "neighbor":{
                "203.0.113.2":{"remote-as":"64499","address-family":{"ipv4-unicast":{"route-map":{"import":"FROM"}}}},
                "203.0.113.3":{"remote-as":"64498","address-family":{"ipv4-unicast":{}}}
            }
        }}
    });
    let rows = [
        ("203.0.113.0/29", "connected", None, "eth0"),
        ("192.0.2.0/24", "connected", None, "eth1"),
        (prefix, "bgp", Some("203.0.113.2"), "eth0"),
    ];
    let devices = vec![Input::Vyos {
        name: "v".into(),
        file: "v/config".into(),
        config: config.to_string().into_bytes(),
        collected: Collected {
            routes: rows
                .into_iter()
                .enumerate()
                .map(|(i, (prefix, protocol, hop, interface))| RouteRow {
                    vrf: "default".into(),
                    prefix: prefix.into(),
                    protocol: protocol.into(),
                    selected: true,
                    next_hop: hop.map(Into::into),
                    interface: Some(interface.into()),
                    kind: None,
                    active: None,
                    span: row_span("v", "routes", "b1", i as u64),
                    distance: None,
                    metric: None,
                })
                .collect(),
            ..Collected::default()
        },
    }];
    let preferred = "203.0.113.2";
    let backup = "203.0.113.3";
    let received = |hop: &str, path: &str, communities: &str| {
        json!({
            "received-routes":{"answer":{"receivedRoutes":{(prefix):{
                "network":prefix,"nextHop":hop,"metric":0,"weight":0,
                "path":path,"origin":"IGP","community":{"string":communities}
            }},"totalPrefixCounter":1}}
        })
    };
    let data = json!({"default":{
        (preferred):received(preferred,"64499 64497","65535:0 64496:1"),
        (backup):received(backup,"64498","64496:1")
    }});
    let tables = BTreeMap::from([(
        "v".into(),
        BTreeMap::from([(
            rsim_ingest::bgp_routes::ROUTES.into(),
            Section::Fresh(data.to_string().into_bytes(), "v/bgp_routes".into()),
        )]),
    )]);
    // An outside path that matches the collected route supplies a seed.
    // Two in-estate origins let the guard compare the same result independently.
    let outside = devices;
    for seeded in [false, true] {
        let mut devices = outside.clone();
        let tables = if seeded {
            tables.clone()
        } else {
            BTreeMap::new()
        };
        if !seeded {
            for (name, hop, asn, id, sets) in [
                (
                    "a",
                    preferred,
                    64499,
                    2,
                    "  set as-path prepend 64497\n  set community 65535:0 64496:1",
                ),
                ("b", backup, 64498, 3, "  set community 64496:1"),
            ] {
                let text = format!(
                    "hostname {name}
feature bgp
interface Ethernet1/1
  no switchport
  ip address {hop}/29
  no shutdown
ip route {prefix} Null0
route-map SEND permit 10
{sets}
router bgp {asn}
  router-id 192.0.2.{id}
  address-family ipv4 unicast
    network {prefix}
  neighbor 203.0.113.1
    remote-as 64501
    address-family ipv4 unicast
      send-community
      route-map SEND out
"
                );
                let routes = [
                    ("203.0.113.0/29", "direct", "Ethernet1/1"),
                    (prefix, "static", "Null0"),
                ]
                .into_iter()
                .enumerate()
                .map(|(i, (prefix, protocol, interface))| RouteRow {
                    vrf: "default".into(),
                    prefix: prefix.into(),
                    protocol: protocol.into(),
                    selected: true,
                    next_hop: None,
                    interface: Some(interface.into()),
                    kind: None,
                    active: None,
                    span: row_span(name, "routes", "b1", i as u64),
                    distance: None,
                    metric: None,
                })
                .collect();
                devices.push(Input::Nxos {
                    name: name.into(),
                    file: format!("{name}/config"),
                    config: text.into_bytes(),
                    sections: BTreeMap::new(),
                    collected: Collected {
                        routes,
                        ..Collected::default()
                    },
                });
            }
        }
        let snapshot = assemble_with(devices.clone(), &tables);
        assert_eq!(
            row(&snapshot, "v", prefix).0,
            if seeded {
                Category::Seeded
            } else {
                Category::Match
            },
            "{:?}",
            gaps(&snapshot)
        );
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
        let hashes = BTreeMap::from([(("v".into(), "config".into()), "original".into())]);
        let key = RouteKey::unicast(prefix.parse().unwrap());
        let mut keep = config.clone();
        keep["policy"]["route-map"]["FROM"]["rule"]["10"]["set"]
            .as_object_mut()
            .unwrap()
            .remove("community");
        let keep = Layer::Source(SourcePatch::ReplaceSection {
            device: "v".into(),
            section: "config".into(),
            base_blob_hash: "original".into(),
            text: keep.to_string(),
        });
        let drain = Layer::parse("bgp-graceful-shutdown v default 203.0.113.2").unwrap();
        let down = Layer::parse("session-down bgp v default 203.0.113.3").unwrap();
        for (layers, winner, preference) in [
            (vec![keep.clone()], backup, 100),
            (vec![keep, down.clone()], preferred, 0),
            (vec![drain.clone()], backup, 100),
            (vec![drain, down], preferred, 0),
            (vec![Layer::parse("drain-device v").unwrap()], backup, 0),
            (vec![], preferred, 200),
        ] {
            let full =
                estate::assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
            let held = estate::assemble_scenario_on(
                &base,
                &twin,
                devices.clone(),
                &tables,
                &hashes,
                &layers,
            )
            .unwrap();
            delta::same(&full, &held, &twin);
            let run = |e: Estate| {
                let b = e.bgp_routing.as_ref().unwrap();
                let process = b.input.processes.iter().find(|p| p.device == "v").unwrap();
                let n = &process.neighbors[&ip(winner)];
                assert!(!n.shutdown);
                let result = b.result.as_deref().unwrap().as_ref().unwrap();
                let state = result.routes.route("v", "default", &key).unwrap();
                let RouteState::Selected(s) = &*state else {
                    panic!("{layers:?} {state:?}")
                };
                let path = &s.best;
                assert_eq!(path.next_hop, Some(ip(winner)), "{layers:?} {path:?}");
                assert_eq!(path.local_pref.unwrap_or(100), preference, "{layers:?}");
                assert_eq!(path.tag, (winner == preferred).then_some(42), "{layers:?}");
                assert_eq!(
                    path.communities.contains(&Community::GRACEFUL_SHUTDOWN),
                    preference == 0,
                    "{layers:?}"
                );
                assert_eq!(
                    path.communities.contains(&Community::new(64496, 1)),
                    winner == backup || matches!(layers.first(), Some(Layer::Source(_))),
                    "{layers:?}"
                );
                let t = e.builder.build().unwrap();
                let h = Header::request(ip("192.0.2.7"), ip("198.51.100.130"), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443)
                    .with_tcp_flags(0x02);
                let q = Query::path(&t, &h).with_ingress("v", "eth1");
                let answer = Executor::new(&t).run(&q).unwrap();
                assert!(answer.branch_count() > 0);
                for (index, branch) in answer.branches().enumerate() {
                    let route = branch
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "v/route")
                        .unwrap();
                    assert!(
                        route.reason.detail.contains(&format!("via {winner}")),
                        "{layers:?} {route:?}"
                    );
                    assert!(
                        matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(winner)),
                        "{layers:?} {:?}",
                        branch.verdict
                    );
                    assert!(answer.reply_of(index).is_none());
                }
                answer
            };
            delta::same_path(&run(full), &run(held));
        }
    }
}

fn xr_linked_inputs() -> Vec<Input> {
    use rsim_ingest::collected::{LinkRow, NeighbourRow};
    let mut devices = inputs();
    // Supply both directions of the two links on the reply path.
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    collected.links.push(LinkRow {
        interface: "Ethernet1/1".into(),
        mac: Some("00:00:5e:00:53:11".into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span("n1", "links", "b3", 1),
    });
    collected.neighbours.push(NeighbourRow {
        interface: "Ethernet1/1".into(),
        ip: "198.51.100.2".into(),
        mac: Some("00:00:5e:00:53:22".into()),
        state: None,
        span: row_span("n1", "neighbours", "b2", 0),
    });
    for (index, port, local, mac, peer, remote, peer_mac, peer_port) in [
        (1, 0, 2, 22, "n1", 1, 11, "Ethernet1/1"),
        (1, 1, 5, 23, "x2", 6, 32, "TenGigE0/0/0/0"),
        (2, 0, 6, 32, "x1", 5, 23, "TenGigE0/0/0/1"),
    ] {
        let Input::Iosxr { name, sections, .. } = &mut devices[index] else {
            unreachable!()
        };
        let iface = format!("TenGigE0/0/0/{port}");
        for (section, data) in [
            (
                "interfaces",
                format!(
                    "{iface} is up, line protocol is up\n  Hardware is TenGigE, address is 0000.5e00.53{mac} (bia 0000.5e00.53{mac})\n  Internet address is 198.51.100.{local}/30\n  MTU 1514 bytes, BW 10000000 Kbit (Max: 10000000 Kbit)\n\n"
                ),
            ),
            (
                "arp",
                format!(
                    "Address         Age        Hardware Addr   State      Type  Interface\n198.51.100.{remote}    00:00:41   0000.5e00.53{peer_mac}  Dynamic    ARPA  {iface}\n"
                ),
            ),
            (
                "lldp",
                format!(
                    "------------------------------------------------\nLocal Interface: {iface}\nChassis id: 0000.5e00.53{peer_mac}\nPort id: {peer_port}\nSystem Name: {peer}\n\n"
                ),
            ),
        ] {
            sections
                .entry(section.into())
                .or_insert_with(|| (vec![], format!("{name}/{section}")))
                .0
                .extend(data.bytes());
        }
    }
    devices
}

#[test]
fn xr_remote_forwarding_follows_the_installed_redistribution_source() {
    use rsim_core::VerdictKind;
    let devices = xr_linked_inputs();
    let tables = x1_tables();
    let twin = assemble_with(devices.clone(), &tables)
        .builder
        .build()
        .unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    use rsim_routing::bgp::OspfRouteType;
    let p: rsim_core::Prefix = "203.0.113.64/26".parse().unwrap();
    let local = ("x1".to_string(), "default".to_string());
    let remote = ("x2".to_string(), "default".to_string());
    let config = fixture("x1-config.txt").replace(
        " area 0\n  interface Loopback0\n",
        " redistribute bgp 64502\n area 0\n  interface Loopback0\n",
    );
    let hashes = BTreeMap::from([(("x1".into(), "config".into()), "base".into())]);
    let query = |estate: Estate| {
        let t = estate.builder.build().unwrap();
        let h = Header::request(ip("192.0.2.65"), ip("203.0.113.65"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443);
        let q = Query::path(&t, &h).with_ingress("x2", "TenGigE0/0/0/0");
        Executor::new(&t).run(&q).unwrap()
    };
    for (primary, down, external) in [
        ("192.0.2.254 1", false, true),
        ("198.51.100.1 1", false, false),
        ("", false, true),
        ("", true, false),
        ("198.51.100.1 20", false, false),
        ("198.51.100.1 21", false, true),
    ] {
        let line = if primary.is_empty() {
            String::new()
        } else {
            format!("  {p} {primary}\n")
        };
        let text = format!(
            "{config}\nrouter static\n address-family ipv4 unicast\n{line}  {p} 198.51.100.6 250\n !\n!\n"
        );
        let mut layers = vec![Layer::Source(SourcePatch::ReplaceSection {
            device: "x1".into(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text,
        })];
        if down {
            layers.push(Layer::parse("session-down bgp x1 default 198.51.100.1").unwrap());
        }
        let full = estate::assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, devices.clone(), &tables, &hashes, &layers)
                .unwrap();
        delta::same(&full, &held, &twin);
        let answers = [full, held].map(|estate| {
            let b = estate.bgp_routing.as_ref().unwrap();
            let installed = |node| {
                b.installed
                    .get(node)
                    .and_then(|i| i.routes.get(&p))
                    .copied()
            };
            assert_eq!(installed(&local), external.then_some(false));
            // OSPF wins over iBGP at x2 only while x1 exports its eBGP winner.
            assert_eq!(
                installed(&remote),
                (!external && !down).then_some(true),
                "{primary} {down}"
            );
            assert_eq!(
                b.igp[&remote]
                    .ospf_types
                    .get(&p)
                    .map(|v| v.as_ref().unwrap().1),
                external.then_some(OspfRouteType::External2)
            );
            query(estate)
        });
        delta::same_path(&answers[0], &answers[1]);
        for answer in answers {
            assert_eq!(answer.branch_count(), 1);
            let branch = answer.branches().next().unwrap();
            let route = |d: &str| {
                branch
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == d)
                    .map(|s| s.reason.detail.as_str())
            };
            if down {
                assert_eq!(branch.verdict.kind(), VerdictKind::Drop, "{answer:?}");
                assert!(route("x1/route").is_none());
                assert!(answer.reply_of(0).is_none());
            } else {
                assert_eq!(
                    branch.verdict.kind(),
                    VerdictKind::Deliver,
                    "{primary} {answer:?}"
                );
                assert!(route("x2/route").unwrap().contains("198.51.100.5"));
                assert!(route("x1/route").unwrap().contains("198.51.100.1"));
                delivered_reply(&answer, "x2", "203.0.113.65", "192.0.2.65");
                assert_eq!(
                    answer.reply_of(0).unwrap().verdict().unwrap().kind(),
                    VerdictKind::Deliver
                );
            }
        }

        // Feeding the external back as a local BGP route removes its
        // own source. A static winner or a withdrawn peer breaks the cycle.
        let mut feedback_hashes = hashes.clone();
        feedback_hashes.insert(("x2".to_string(), "config".to_string()), "base".to_string());
        layers.push(Layer::Source(SourcePatch::ReplaceSection {
            device: "x2".into(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text: fixture("x2-config.txt").replace(
                "  network 203.0.113.128/26\n",
                "  network 203.0.113.128/26\n  redistribute ospf CORE match external\n",
            ),
        }));
        let full =
            estate::assemble_scenario(devices.clone(), &tables, &feedback_hashes, &layers).unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &twin,
            devices.clone(),
            &tables,
            &feedback_hashes,
            &layers,
        )
        .unwrap();
        delta::same(&full, &held, &twin);
        let feedback = [full, held].map(|estate| {
            let r = estate
                .bgp_routing
                .as_ref()
                .unwrap()
                .result
                .as_deref()
                .unwrap()
                .as_ref()
                .unwrap();
            assert_eq!(
                r.affected
                    .contains(&rsim_routing::bgp::RouteKey::unicast(p)),
                external,
                "{primary} {down}"
            );
            query(estate)
        });
        delta::same_path(&feedback[0], &feedback[1]);
        for answer in feedback {
            if external {
                assert_eq!(
                    answer.verdict().unwrap().kind(),
                    VerdictKind::Unknown,
                    "{primary} {answer:?}"
                );
                assert!(answer.reply_of(0).is_none());
            } else {
                assert_eq!(
                    answer.verdict().unwrap().kind(),
                    if down {
                        VerdictKind::Drop
                    } else {
                        VerdictKind::Deliver
                    }
                );
                assert_eq!(answer.reply_of(0).is_some(), !down);
                if !down {
                    delivered_reply(&answer, "x2", "203.0.113.65", "192.0.2.65");
                }
            }
        }
    }
}

#[test]
fn a_remote_advertisement_cannot_reconstruct_another_snapshot() {
    use rsim_ingest::bgp_routes::ROUTES;
    use rsim_store::{Class, Format, SectionEntry, SectionStatus};
    for (cycle, expected) in [(7, true), (8, false)] {
        let mut tables = x1_tables();
        let Section::Fresh(bytes, file) = tables.get_mut("x1").unwrap().remove(ROUTES).unwrap()
        else {
            unreachable!()
        };
        tables.get_mut("x1").unwrap().insert(
            ROUTES.into(),
            Section::Recorded {
                requested: None,
                snapshot: cycle,
                file,
                bytes: Some(bytes),
                entry: Some(Box::new(SectionEntry {
                    name: ROUTES.into(),
                    command: "peer tables".into(),
                    class: Class::Observation,
                    format: Format::Text,
                    change_hash: None,
                    blob: None,
                    status: SectionStatus::Fresh,
                    collected_at: Some(111),
                })),
            },
        );
        tables.entry("n1".into()).or_default().insert(
            ROUTES.into(),
            Section::Recorded {
                requested: None,
                snapshot: 7,
                file: "n1/bgp_routes".into(),
                bytes: None,
                entry: None,
            },
        );
        let estate = assemble_with(inputs(), &tables);
        let seed = estate
            .bgp_routing
            .as_ref()
            .unwrap()
            .input
            .seeds
            .iter()
            .find(|s| s.device == "n1")
            .unwrap();
        assert_eq!(seed.path.as_path_known, expected, "cycle {cycle}");
        if !expected {
            assert!(seed.path.export_witness.is_none());
            assert!(
                !seed
                    .path
                    .spans
                    .iter()
                    .any(|s| s.file.as_ref() == "x1/bgp_routes")
            );
        }
    }
}

#[test]
fn remote_path_proof_needs_a_fresh_table_in_the_session_vrf() {
    use rsim_ingest::bgp_routes::ROUTES;
    use rsim_store::{Class, Format, SectionEntry, SectionStatus};
    for stale in [false, true] {
        for other_vrf in [false, true] {
            let mut tables = x1_tables();
            let table = tables.get_mut("x1").unwrap().get_mut(ROUTES).unwrap();
            let Section::Fresh(bytes, file) = table else {
                unreachable!()
            };
            if other_vrf {
                *bytes = String::from_utf8_lossy(bytes)
                    .replace("NEIGHBOR: default", "NEIGHBOR: BLUE")
                    .into_bytes();
            }
            if stale {
                *table = Section::of(
                    &SectionEntry {
                        name: ROUTES.into(),
                        command: "peer tables".into(),
                        class: Class::Observation,
                        format: Format::Text,
                        change_hash: None,
                        blob: None,
                        status: SectionStatus::Old {
                            error: "timeout".into(),
                        },
                        collected_at: Some(111),
                    },
                    Some(bytes.clone()),
                    file.clone(),
                );
            }
            let estate = assemble_with(inputs(), &tables);
            let build = estate.bgp_routing.as_ref().unwrap();
            let seed = build.input.seeds.iter().find(|s| s.device == "n1").unwrap();
            let expected = !stale && !other_vrf;
            assert_eq!(seed.path.as_path_known, expected);
            let proof = build.as_path_sources.get(&(
                seed.device.clone(),
                seed.vrf.clone(),
                seed.key.prefix,
                seed.neighbor,
            ));
            assert_eq!(proof.is_some(), expected);
            if let Some(rows) = proof {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].import_policies.as_ref(), ["FROM-N1"]);
                assert_eq!(rows[0].receiver.device, "x1");
            }
        }
    }
}

#[test]
fn only_an_explicit_empty_extended_list_rules_out_other_targets() {
    use rsim_routing::bgp::AttributeEvidence::{Known, Unread, Unsupported};
    for (column, expected) in [
        (None, Unread),
        (Some(serde_json::json!([])), Known),
        (Some(serde_json::json!(["unread"])), Unsupported),
        (Some(serde_json::json!(null)), Unread),
    ] {
        let sections = n1_section(|v| {
            if let Some(value) = &column {
                for row in received_rows(v) {
                    row["TABLE_path"]["ROW_path"][0]["extended-communities"] = value.clone();
                }
            }
        });
        let estate = assemble_with(inputs(), &sections);
        let seed = estate
            .bgp_routing
            .as_ref()
            .unwrap()
            .input
            .seeds
            .iter()
            .find(|s| s.device == "n1" && s.received)
            .unwrap();
        let evidence = seed.path.community_evidence();
        assert_eq!(evidence.extended, expected);
        assert_eq!(evidence.large, Unread);
    }
}

#[test]
fn bounded_imports_cannot_beat_an_equal_length_static_discard() {
    use rsim_core::ReasonCode;
    for (len, complete) in [(27, true), (27, false), (26, false)] {
        let n1=format!("{}  neighbor 203.0.113.3\n    remote-as 64498\n    address-family ipv4 unicast\n      route-map BACKUP in\n",
            fixture("n1-config.txt").replace("203.0.113.1/30","203.0.113.1/29").replace("router bgp 64501",&format!("ip prefix-list MORE seq 5 permit 203.0.0.0/14 le {len}\nroute-map BACKUP deny 10\n  match ip address prefix-list MORE\nrouter bgp 64501")));
        let inputs = || {
            let mut data = inputs_with(&n1, &fixture("x1-config.txt"));
            let Input::Nxos { collected, .. } = &mut data[0] else {
                unreachable!()
            };
            collected.routes[2].prefix = "203.0.113.0/29".into();
            data
        };
        let sections = n1_section(|v| {
            let received = if complete {
                serde_json::json!({"answer":{}})
            } else {
                serde_json::json!({"failed":"unavailable"})
            };
            v["default"]["203.0.113.3"] =
                serde_json::json!({"received-routes":received,"routes":{"answer":{}}});
        });
        let hashes = BTreeMap::from([(("n1".into(), "config".into()), "original".into())]);
        let edit = Layer::Source(SourcePatch::ReplaceSection {
            device: "n1".into(),
            section: "config".into(),
            base_blob_hash: "original".into(),
            text: n1.replace("BACKUP deny", "BACKUP permit"),
        });
        let twin = assemble_with(inputs(), &sections).builder.build().unwrap();
        let base = estate::assemble_base(inputs(), &sections, &twin).unwrap();
        for layers in [vec![], vec![edit.clone()], vec![], vec![edit]] {
            let full = estate::assemble_scenario(inputs(), &sections, &hashes, &layers).unwrap();
            let held =
                estate::assemble_scenario_on(&base, &twin, inputs(), &sections, &hashes, &layers)
                    .unwrap();
            delta::same(&full, &held, &twin);
            for e in [full, held] {
                let t = e.builder.build().unwrap();
                for dst in ["198.51.100.130", "203.0.113.130"] {
                    let h = Header::request(ip("198.51.100.200"), ip(dst), PROTO_TCP)
                        .with_src_port(40000)
                        .with_dst_port(22)
                        .with_tcp_flags(2);
                    let a = Executor::new(&t)
                        .run(
                            &Query::path(&t, &h)
                                .with_ingress("n1", "Ethernet1/3")
                                .without_reply(),
                        )
                        .unwrap();
                    let b = a.branches().next().unwrap();
                    let s = b
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "n1/route")
                        .unwrap();
                    if dst.starts_with("198.") {
                        assert!(s.reason.detail.contains("via 203.0.113.2"));
                        continue;
                    }
                    let expected = if !layers.is_empty() && len > 26 && !complete {
                        ReasonCode::IncompleteTable
                    } else {
                        ReasonCode::NullRoute
                    };
                    assert_eq!(s.reason.code, expected, "{len} {complete} {:?}", s.reason);
                }
            }
        }
    }
}

fn loopback_peers_with_covering_defaults(allow_default: bool) -> Vec<Input> {
    let mut devices = xr_linked_inputs();
    // x1 and x2 both default to x3. x3 learns x2's loopback over x1.
    for (index, port, local, mac, peer, peer_mac, remote_port) in [
        (1, 2, 9, 24, "x3", 41, 0),
        (3, 0, 10, 41, "x1", 24, 2),
        (3, 1, 13, 42, "x2", 33, 1),
        (2, 1, 14, 33, "x3", 42, 1),
    ] {
        let Input::Iosxr {
            name,
            config,
            sections,
            ..
        } = &mut devices[index]
        else {
            unreachable!()
        };
        let iface = format!("TenGigE0/0/0/{port}");
        let mut text = std::str::from_utf8(config).unwrap().to_string();
        let rib = &mut sections.get_mut("rib").unwrap().0;
        if port == 1 {
            text = text.replace("route-policy PASS\n", &format!("interface {iface}\n ipv4 address 198.51.100.{local} 255.255.255.252\n!\nroute-policy PASS\n"));
            rib.extend(format!("C    198.51.100.12/30 is directly connected, 1d00h, {iface}\nL    198.51.100.{local}/32 is directly connected, 1d00h, {iface}\n").bytes());
        }
        if index != 3 {
            let gateway = if index == 1 { 10 } else { 13 };
            text = text.replace("router bgp 64502\n", &format!("router static\n address-family ipv4 unicast\n  0.0.0.0/0 198.51.100.{gateway}\n !\n!\nrouter bgp 64502\n"));
            rib.extend(format!("S*   0.0.0.0/0 [1/0] via 198.51.100.{gateway}, 1d00h\n").bytes());
            if allow_default {
                text = text.replace(
                    "router bgp 64502\n",
                    "router bgp 64502\n nexthop resolution allow-default\n",
                );
            }
        }
        *config = text.into_bytes();
        for (section, data) in [
            (
                "interfaces",
                format!(
                    "{iface} is up, line protocol is up\n  Hardware is TenGigE, address is 0000.5e00.53{mac} (bia 0000.5e00.53{mac})\n  Internet address is 198.51.100.{local}/30\n  MTU 1514 bytes, BW 10000000 Kbit (Max: 10000000 Kbit)\n\n"
                ),
            ),
            (
                "lldp",
                format!(
                    "------------------------------------------------\nLocal Interface: {iface}\nChassis id: 0000.5e00.53{peer_mac}\nPort id: TenGigE0/0/0/{remote_port}\nSystem Name: {peer}\n\n"
                ),
            ),
        ] {
            sections
                .entry(section.into())
                .or_insert_with(|| (vec![], format!("{name}/{section}")))
                .0
                .extend(data.bytes());
        }
    }
    devices
}

fn loopback_exports(e: &Estate) -> [(bool, bool); 2] {
    let b = e.bgp_routing.as_ref().unwrap();
    let r = b.result.as_deref().unwrap().as_ref().unwrap();
    let key = rsim_routing::bgp::RouteKey::unicast("192.0.2.64/27".parse().unwrap());
    ["x1", "n1"].map(|name| {
        (
            r.routes.route(name, "default", &key).is_some(),
            installed(e, name).contains(&"192.0.2.64/27".to_string()),
        )
    })
}

#[test]
fn xr_default_resolution_does_not_keep_an_export_across_a_partition() {
    // Cisco ASR 9000 IOS XR 6.4.x BGP commands, p. 78. Enable
    // nexthop resolution allow-default before the physical loss.
    let mut devices = loopback_peers_with_covering_defaults(true);
    let base = assemble(devices.clone());
    assert_eq!(loopback_exports(&base), [(true, true); 2]);
    let (detail, _) = lookup(base, "n1", "Ethernet1/3", "192.0.2.70");
    assert!(detail.contains("198.51.100.2"), "{detail}");
    let cut = ["link-down x1:TenGigE0/0/0/1"];
    let broken = scenario_of(devices.clone(), &BTreeMap::new(), &cut).unwrap();
    let igp = &broken.bgp_routing.as_ref().unwrap().igp;
    for (name, peer) in [("x1", "192.0.2.2"), ("x2", "192.0.2.1")] {
        let table = &igp[&pair(name, "default")];
        assert_eq!(table.lookup(ip(peer)).unwrap().0.len(), 0);
        assert_eq!(table.through_default.other.allows(ip(peer)), Some(true));
    }
    let exports = loopback_exports(&broken);
    let kept = sessions(&broken).contains(&pair("x1", "x2"));
    let (detail, _) = lookup(broken, "n1", "Ethernet1/3", "192.0.2.70");
    assert_eq!((kept, exports), (false, [(false, false); 2]), "{detail}");
    assert!(detail.contains("no route"), "{detail}");
    // The same defaults now lead to a usable path via x3.
    let Input::Iosxr { config, .. } = &mut devices[3] else {
        unreachable!()
    };
    *config = std::str::from_utf8(config).unwrap().replace("router bgp 64502\n", "router static\n address-family ipv4 unicast\n  192.0.2.2/32 198.51.100.14 250\n !\n!\nrouter bgp 64502\n").into_bytes();
    let alternate = scenario_of(devices, &BTreeMap::new(), &cut).unwrap();
    assert!(sessions(&alternate).contains(&pair("x1", "x2")));
    assert_eq!(loopback_exports(&alternate), [(true, true); 2]);
    let (detail, _) = lookup(alternate, "n1", "Ethernet1/3", "192.0.2.70");
    assert!(detail.contains("198.51.100.2"), "{detail}");
}

#[test]
fn the_defaults_of_partitioned_loopback_peers_must_reach_both_ends() {
    use rsim_ingest::control::SessionState;
    let mut devices = loopback_peers_with_covering_defaults(false);
    let cut = ["link-down x1:TenGigE0/0/0/1"];
    let check = |e: &Estate, expected| {
        let rows: Vec<_> = e
            .control
            .sessions
            .iter()
            .filter(|s| {
                matches!(
                    (s.device.as_str(), s.far.as_deref()),
                    ("x1", Some("x2")) | ("x2", Some("x1"))
                )
            })
            .collect();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row.state, expected, "{row:?}");
        }
        assert!(sessions(e).contains(&pair("x1", "x3")));
        assert!(sessions(e).contains(&pair("n1", "x1")));
    };
    let base = assemble(devices.clone());
    assert!(sessions(&base).contains(&pair("x1", "x2")));
    assert!(installed(&base, "n1").contains(&"192.0.2.64/27".to_string()));
    let down = scenario_of(devices.clone(), &BTreeMap::new(), &cut).unwrap();
    let igp = &down.bgp_routing.as_ref().unwrap().igp;
    for (name, peer) in [("x1", "192.0.2.2"), ("x2", "192.0.2.1")] {
        assert_eq!(
            igp[&pair(name, "default")]
                .lookup(ip(peer))
                .unwrap()
                .0
                .to_string(),
            "0.0.0.0/0"
        );
    }
    assert!(
        igp[&pair("x3", "default")]
            .lookup(ip("192.0.2.2"))
            .is_none()
    );
    let advertised = loopback_exports;
    assert_eq!(advertised(&base), [(true, true); 2]);
    let rows = down.control.sessions.clone();
    let pair_kept = sessions(&down).contains(&pair("x1", "x2"));
    let exports = advertised(&down);
    let (detail, _) = lookup(down, "n1", "Ethernet1/3", "192.0.2.70");
    assert_eq!(
        (pair_kept, exports),
        (false, [(false, false); 2]),
        "{detail} {rows:?}"
    );
    assert!(detail.contains("no route"), "{detail}");
    check(
        &scenario_of(devices.clone(), &BTreeMap::new(), &cut).unwrap(),
        SessionState::Down,
    );
    let Input::Iosxr { config, .. } = &mut devices[3] else {
        unreachable!()
    };
    *config = std::str::from_utf8(config).unwrap().replace("router bgp 64502\n", "router static\n address-family ipv4 unicast\n  192.0.2.2/32 198.51.100.14 250\n !\n!\nrouter bgp 64502\n").into_bytes();
    let alternate = scenario_of(devices.clone(), &BTreeMap::new(), &cut).unwrap();
    assert!(sessions(&alternate).contains(&pair("x1", "x2")));
    assert!(
        !alternate
            .control
            .sessions
            .iter()
            .any(|s| s.layer && s.state != SessionState::Up)
    );
    let Input::Iosxr { sections, .. } = &mut devices[2] else {
        unreachable!()
    };
    let lldp = &mut sections.get_mut("lldp").unwrap().0;
    *lldp = std::str::from_utf8(lldp)
        .unwrap()
        .replace(
            "Port id: TenGigE0/0/0/1\nSystem Name: x3",
            "Port id: TenGigE0/0/0/9\nSystem Name: x3",
        )
        .into_bytes();
    let missing = scenario_of(devices, &BTreeMap::new(), &cut).unwrap();
    check(&missing, SessionState::Unknown);
    assert!(!sessions(&missing).contains(&pair("x1", "x2")));
    assert!(
        missing
            .control
            .sessions
            .iter()
            .any(|s| s.layer && s.cause.contains("transport"))
    );
}

#[test]
fn the_igp_view_of_an_frr_router_installs_a_static_route_through_a_discard_route() {
    use serde_json::json;
    let mut config = json!({
        "interfaces":{"ethernet":{"eth0":{"address":["192.0.2.1/24"]}}},
        "protocols":{
            "static":{"route":{
                "198.51.100.0/24":{"blackhole":{}},
                "203.0.113.0/24":{"next-hop":{"198.51.100.1":{}}}
            }},
            "bgp":{
                "system-as":"64501","parameters":{"router-id":"192.0.2.1"},
                "address-family":{"ipv4-unicast":{"network":{"203.0.113.0/24":{}}}}
            }
        }
    });
    config["protocols"]["bgp"]["neighbor"] =
        json!({"192.0.2.2":{"remote-as":"64501","address-family":{"ipv4-unicast":{}}}});
    let peer = json!({
        "interfaces":{"ethernet":{"eth0":{"address":["192.0.2.2/24"]}}},
        "protocols":{"bgp":{"system-as":"64501","parameters":{"router-id":"192.0.2.2"},
        "address-family":{"ipv4-unicast":{}},"neighbor":{"192.0.2.1":{"remote-as":"64501","address-family":{"ipv4-unicast":{}}}}}}
    });
    // staticd/static_nht.c:38-43 admits active resolution. In 10.7.1
    // zebra/zebra_nhg.c:1928-1930 preserves a resolved blackhole.
    for state in ["blackhole", "absent", "reachable", "blackhole"] {
        let mut cfg = config.clone();
        let routes = cfg["protocols"]["static"]["route"].as_object_mut().unwrap();
        match state {
            "absent" => {
                routes.remove("198.51.100.0/24");
            }
            "reachable" => {
                routes.insert(
                    "198.51.100.0/24".into(),
                    json!({"next-hop":{"192.0.2.9":{}}}),
                );
            }
            _ => {}
        }
        let input = |name: &str, config: &serde_json::Value| Input::Vyos {
            name: name.into(),
            file: format!("{name}/config"),
            config: config.to_string().into_bytes(),
            collected: Collected {
                routes: vec![RouteRow {
                    vrf: "default".into(),
                    prefix: "192.0.2.0/24".into(),
                    protocol: "connected".into(),
                    selected: true,
                    next_hop: None,
                    interface: Some("eth0".into()),
                    kind: None,
                    active: None,
                    span: row_span(name, "routes", "b1", 0),
                    distance: Some(0),
                    metric: Some(0),
                }],
                neighbours: vec![rsim_ingest::collected::NeighbourRow {
                    interface: "eth0".into(),
                    ip: "192.0.2.9".into(),
                    mac: Some("00:00:5e:00:53:09".into()),
                    state: Some("REACHABLE".into()),
                    span: row_span(name, "neighbours", "b2", 0),
                }],
                frr_version: Some((
                    "10.7.1".into(),
                    rsim_core::SourceSpan::line(format!("{name}/version"), 1),
                )),
                ..Default::default()
            },
        };
        if state == "absent" {
            // VyOS leaves network-import-check disabled unless requested.
            // An unchecked network can be advertised without a RIB route.
            let unchecked = assemble(vec![input("v", &cfg), input("peer", &peer)]);
            assert!(installed(&unchecked, "peer").contains(&"203.0.113.0/24".into()));
        }
        cfg["protocols"]["bgp"]["parameters"]["network-import-check"] = json!({});
        let estate = assemble(vec![input("v", &cfg), input("peer", &peer)]);
        let table = &estate.bgp_routing.as_ref().unwrap().igp[&pair("v", "default")];
        let route = "203.0.113.0/24".parse().unwrap();
        let resolver = "198.51.100.0/24".parse().unwrap();
        let present = state != "absent";
        assert_eq!(table.has_route(route), Some(present), "{state}");
        if present {
            let kind = if state == "blackhole" {
                RouteKind::Null
            } else {
                RouteKind::Static
            };
            assert_eq!(table.plain[&resolver].kind, kind);
            assert_eq!(table.plain[&route].kind, kind);
            assert_eq!(table.plain_sources[&route].kind, kind);
        } else {
            assert!(!table.plain.contains_key(&route));
            assert!(!table.plain.contains_key(&resolver));
        }
        let bgp = estate.bgp_routing.as_ref().unwrap();
        let result = bgp.result.as_deref().unwrap().as_ref().unwrap();
        let key = rsim_routing::bgp::RouteKey::unicast(route);
        for device in ["v", "peer"] {
            assert_eq!(
                result.routes.route(device, "default", &key).is_some(),
                present,
                "{state} {device}"
            );
        }
        assert_eq!(
            installed(&estate, "peer").contains(&"203.0.113.0/24".into()),
            present
        );
        // A snapshot forwards on its observed connected-only RIB. Install
        // the same configuration as an edit over that RIB to exercise the
        // recomputed FIB, independently of the BGP network check above.
        let mut original = cfg.clone();
        let statics = original["protocols"]
            .as_object_mut()
            .unwrap()
            .remove("static")
            .unwrap();
        let layer = snippet("v", &json!({"protocols":{"static":statics}}).to_string());
        let recomputed = assemble_scenario(
            vec![input("v", &original), input("peer", &peer)],
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[layer],
        )
        .unwrap();
        let t = recomputed.builder.build().unwrap();
        let packet = Header::request(
            "192.0.2.10".parse().unwrap(),
            "203.0.113.17".parse().unwrap(),
            PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
        let answer = Executor::new(&t)
            .run(&Query::path(&t, &packet).with_ingress("v", "eth0"))
            .unwrap();
        assert_eq!(answer.branches().count(), 1);
        let branch = answer.branches().next().unwrap();
        let step = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == "v/route")
            .unwrap();
        if state == "reachable" {
            assert!(
                step.reason.detail.contains("192.0.2.9"),
                "{:?}",
                step.reason
            );
            assert!(
                branch
                    .steps
                    .iter()
                    .any(|s| s.function.as_str() == "v/out/eth0"),
                "{:?} {:?}",
                branch.verdict,
                branch
                    .steps
                    .iter()
                    .map(|s| s.function.as_str())
                    .collect::<Vec<_>>()
            );
        } else {
            let rsim_core::Verdict::Drop(why) = branch.verdict else {
                panic!("{state}: {:?}", branch.verdict)
            };
            if present {
                assert!(why.detail.contains("203.0.113.0/24"), "{why:?}");
            } else {
                assert_eq!(why.code, rsim_core::ReasonCode::NoRoute);
            }
            assert!(answer.replies.is_empty());
        }
    }
}
