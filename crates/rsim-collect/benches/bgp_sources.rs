//! One NX-OS border peer, selected RIB rows and a separately generated
//! neighbour table in reverse order. Set RSIM_SOURCE_ROWS (1 to 100000)
//! and RSIM_SOURCE_CASE (complete, partial, missing or conflict).
//! The isolated parser pass is a diagnostic. Assembly parses again.
//! Use a separate run with RSIM_BGP_COUNT=1 for phase heap measurements.
//! RSIM_SOURCE_DISTANCE=1 supplies the same external distance the platform
//! would infer, bypassing the check for competing route kinds.
//! RSIM_SOURCE_CASE=gaps separately measures recursive eligibility with
//! unrelated OSPF gaps. RSIM_SOURCE_ROWS counts unrelated prefixes.

#[path = "bgp_sources/gaps.rs"]
mod gaps;
#[path = "support/measurement.rs"]
mod measurement;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Instant;

use rsim_core::{Prefix, SourceSpan};
use rsim_ingest::bgp::{Answer, Collected as Section};
use rsim_ingest::bgp_routes;
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Input};
use rsim_routing::bgp::{AsPath, BgpResult, ConvergenceKind, Observed, RouteKey, RouteState, Seed};
use serde_json::json;

const FILE: &str = "edge/bgp_routes";
const PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
const CONFIG: &str = "hostname edge
feature bgp
interface Ethernet1/1
  no switchport
  ip address 203.0.113.1/30
  no shutdown
router bgp 64501
  router-id 192.0.2.11
  address-family ipv4 unicast
  neighbor 203.0.113.2
    remote-as 64499
    address-family ipv4 unicast
";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Complete,
    Partial,
    Missing,
    Conflict,
}

fn prefix(i: u32) -> Prefix {
    // All generated host routes lie in the benchmarking network.
    format!(
        "{}/32",
        Ipv4Addr::from(u32::from(Ipv4Addr::new(198, 18, 0, 0)) + i)
    )
    .parse()
    .unwrap()
}

fn input(n: u32, distance: Option<u8>) -> Input {
    let routes = (0..n)
        .map(|i| RouteRow {
            vrf: "default".into(),
            prefix: prefix(i).to_string().into(),
            protocol: "bgp-64501".into(),
            selected: true,
            next_hop: Some("203.0.113.2".into()),
            interface: Some("Ethernet1/1".into()),
            kind: None,
            active: None,
            span: row_span("edge", "routes", "base", u64::from(i)),
            distance,
            metric: None,
        })
        .collect();
    Input::Nxos {
        name: "edge".into(),
        config: CONFIG.as_bytes().to_vec(),
        file: "edge/config".into(),
        collected: Collected {
            routes,
            ..Collected::default()
        },
        sections: BTreeMap::new(),
    }
}

fn section(n: u32, case: Case) -> Vec<u8> {
    if case == Case::Missing {
        return Vec::new();
    }
    let direction = if case == Case::Complete {
        "received-routes"
    } else {
        "routes"
    };
    let holder = json!({"TABLE_prefix": {"ROW_prefix": "rows"}});
    let safi = json!({"TABLE_safi": {"ROW_safi": holder}});
    let afi = json!({"TABLE_afi": {"ROW_afi": safi}});
    let answer = json!({"TABLE_vrf": {"ROW_vrf": afi}});
    let table = json!({"default":{"203.0.113.2":{(direction):{"answer":answer}}}}).to_string();
    let (start, end) = table.split_once("\"rows\"").unwrap();
    // Stream each prefix to keep the generator's heap separate from the
    // cost of holding a full parsed table.
    let mut bytes = start.as_bytes().to_vec();
    bytes.push(b'[');
    for i in (0..n).rev() {
        let path = json!({"aspath":"64499","ipnexthop":"203.0.113.2","origin":"i",
            "metric":0,"localpref":100,"weight":0,"community":"64499:1","best":true});
        let mut paths = vec![path];
        if case == Case::Conflict && i.is_multiple_of(100) {
            paths.push(json!({"aspath":"64499 64498","ipnexthop":"203.0.113.2","origin":"i"}));
        }
        let row = json!({"ipprefix":prefix(i).to_string(),"TABLE_path":{"ROW_path":paths}});
        serde_json::to_writer(&mut bytes, &row).unwrap();
        if i > 0 {
            bytes.push(b',');
        }
    }
    if case != Case::Complete {
        // Force fallback to installed observations. Each readable row
        // still supplies evidence, except contradictory paths.
        bytes.extend_from_slice(br#",{"ipprefix":"invalid","TABLE_path":{"ROW_path":[{}]}}"#);
    }
    bytes.push(b']');
    bytes.extend_from_slice(end.as_bytes());
    bytes
}

fn verify(n: u32, case: Case, seeds: &[Seed]) {
    assert_eq!(seeds.len(), n as usize);
    let mut expected = BTreeMap::new();
    let mut row = 1;
    for i in (0..n).rev() {
        let conflict = case == Case::Conflict && i.is_multiple_of(100);
        let mut spans = Vec::new();
        if case != Case::Complete {
            spans.push(row_span("edge", "routes", "base", u64::from(i)));
        }
        let known = case != Case::Missing && !conflict;
        if known {
            spans.push(SourceSpan::row(FILE, row));
        }
        expected.insert(prefix(i), (known, spans));
        row += 1 + u32::from(conflict);
    }
    let path = AsPath::sequence(&[64499]);
    for s in seeds {
        assert_eq!(s.device, "edge");
        assert_eq!(s.vrf, "default");
        assert_eq!(s.neighbor, PEER);
        assert_eq!(s.received, case == Case::Complete);
        assert_eq!(s.path.attributes_collected, case == Case::Complete);
        let (known, spans) = expected
            .remove(&s.key.prefix)
            .expect("unique generated prefix");
        assert_eq!(s.path.as_path_known, known);
        if known {
            assert_eq!(s.path.as_path, path);
        }
        assert_eq!(s.path.spans, spans);
    }
}

fn verify_routes(n: u32, case: Case, observed: &[Observed], result: &BgpResult) {
    assert_eq!(observed.len(), n as usize);
    assert_eq!(result.groups.len(), n as usize);
    assert_eq!(result.routes.len(), n as usize);
    assert_eq!(result.worst, ConvergenceKind::Converged);
    assert!(result.affected.is_empty());
    // The installed RIB marks every next hop. Only the complete table
    // independently marks the peer as best.
    let peer = std::net::IpAddr::V4(PEER);
    for (i, row) in (0..n).zip(observed) {
        let key = RouteKey::unicast(prefix(i));
        assert_eq!(row.device, "edge");
        assert_eq!(row.vrf, "default");
        assert_eq!(row.key, key);
        assert_eq!(row.next_hops.len(), 1);
        assert!(row.next_hops.contains(&peer));
        if case == Case::Complete {
            assert_eq!(row.peers.len(), 1);
            assert!(row.peers.contains(&peer));
        } else {
            assert!(row.peers.is_empty());
        }
        let route = result.routes.route("edge", "default", &key).unwrap();
        let RouteState::Selected(selection) = route.as_ref() else {
            panic!("expected an installed choice for {key:?}, got {route:?}");
        };
        assert_eq!(selection.best.next_hop, Some(peer));
        assert!(selection.others.is_empty());
    }
}

fn main() {
    measurement::enable();
    let n: u32 = std::env::var("RSIM_SOURCE_ROWS").map_or(1000, |s| s.parse().unwrap());
    let name = std::env::var("RSIM_SOURCE_CASE").unwrap_or_else(|_| "complete".into());
    if name == "gaps" {
        return gaps::run(n);
    }
    assert!((1..=100_000).contains(&n));
    let case = match name.as_str() {
        "complete" => Case::Complete,
        "partial" => Case::Partial,
        "missing" => Case::Missing,
        "conflict" => Case::Conflict,
        _ => panic!("expected complete, partial, missing or conflict"),
    };
    let distance = (std::env::var("RSIM_SOURCE_DISTANCE").as_deref() == Ok("1")).then_some(20);
    println!("distance={distance:?}");
    let heap = measurement::begin();
    let start = Instant::now();
    let input = input(n, distance);
    let bytes = section(n, case);
    let elapsed = start.elapsed();
    heap.finish("generate");
    println!(
        "case={name} rows={n} bytes={} generate_us={}",
        bytes.len(),
        elapsed.as_micros()
    );
    let mut sessions = BTreeMap::new();
    if case != Case::Missing {
        let heap = measurement::begin();
        let start = Instant::now();
        let tables = bgp_routes::read("nxos", Answer::Fresh(&bytes, FILE));
        let elapsed = start.elapsed();
        heap.finish("parse");
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].complete(), case == Case::Complete);
        let duplicates = if case == Case::Conflict {
            n.div_ceil(100)
        } else {
            0
        };
        assert_eq!(tables[0].rows.len(), (n + duplicates) as usize);
        println!(
            "table={:?} duplicates={duplicates} parse_us={}",
            tables[0].outcome,
            elapsed.as_micros()
        );
        sessions.insert(
            "edge".into(),
            BTreeMap::from([(
                bgp_routes::ROUTES.into(),
                Section::Fresh(bytes, FILE.into()),
            )]),
        );
    }
    let heap = measurement::begin();
    let start = Instant::now();
    let estate = estate::assemble_with(vec![input], &sessions);
    let elapsed = start.elapsed();
    heap.finish("assemble");
    let b = estate.bgp_routing.as_ref().unwrap();
    let r = b.result.as_deref().unwrap().as_ref().unwrap();
    println!(
        "assemble_us={} seeds={} observations={} groups={} routes={} affected={} worst={:?}",
        elapsed.as_micros(),
        b.input.seeds.len(),
        b.input.observed.len(),
        r.groups.len(),
        r.routes.len(),
        r.affected.len(),
        r.worst
    );
    let heap = measurement::begin();
    let start = Instant::now();
    let twin = estate.builder.build().unwrap();
    let elapsed = start.elapsed();
    heap.finish("twin");
    println!("twin_us={}", elapsed.as_micros());
    drop(twin);
    let start = Instant::now();
    verify(n, case, &b.input.seeds);
    println!("verify_us={}", start.elapsed().as_micros());
    let start = Instant::now();
    verify_routes(n, case, &b.input.observed, r);
    println!("verify_routes_us={}", start.elapsed().as_micros());
}
