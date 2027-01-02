//! The OSPF area benchmark: 1 backbone area of `RSIM_OSPF_ROUTERS` routers
//! (default 1,000) in a grid of `RSIM_OSPF_COLUMNS` columns (default 32).
//! Each router has a loopback and a point-to-point link of cost 10 to the
//! router on its right and to the router below it, so the area has many
//! equal-cost paths. Set `RSIM_OSPF_COLUMNS=1` for a chain or
//! `RSIM_OSPF_SHAPE=star` for links from the first router to all others.
//! A counting allocator measures the peak heap above the
//! start of each measure and the count of allocations.
//! Counting updates shared counters for every successful allocation.
//! For timing without counter contention, use `RSIM_OSPF_COUNT=0`.
//!
//! The benchmark prints the time and the peak heap of the build of the
//! databases, of the calculation of each router on 1 thread, and of the
//! calculations on `RSIM_OSPF_THREADS` threads (default the available
//! parallelism), with the count of routes. The 2 runs give the same
//! calculations.

// The global allocator needs `unsafe`. It is only in this benchmark binary.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::time::Instant;

use rsim_core::SourceSpan;
use rsim_routing::Platform;
use rsim_routing::ospf::build::{RouterInput, build};
use rsim_routing::ospf::config::{Area, NetworkType, OspfInterface, Process, RouterConfig};
use rsim_routing::ospf::{
    AreaType, BACKBONE, Database, OspfProfile, RouterId, Version, compute_all, threads_for,
};

struct Counting;

static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);
static ALLOCS: AtomicIsize = AtomicIsize::new(0);
static COUNT: AtomicBool = AtomicBool::new(true);

fn grew(by: isize, allocs: isize) {
    if COUNT.load(Ordering::Relaxed) {
        let now = LIVE.fetch_add(by, Ordering::Relaxed) + by;
        PEAK.fetch_max(now, Ordering::Relaxed);
        if allocs != 0 {
            ALLOCS.fetch_add(allocs, Ordering::Relaxed);
        }
    }
}

// SAFETY: All blocks belong to System. The counters never inspect the
// blocks or change their layout, alignment or ownership.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid nonzero layout.
        let block = unsafe { System.alloc(l) };
        if !block.is_null() {
            grew(l.size() as isize, 1);
        }
        block
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        grew(-(l.size() as isize), 0);
        // SAFETY: The caller transfers the live System block and its
        // original layout exactly once. No access follows deallocation.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        // SAFETY: The caller owns this live System allocation with layout l.
        // The new size is nonzero and valid at the same alignment. A null
        // result leaves the old allocation live and its charge unchanged.
        let block = unsafe { System.realloc(p, l, n) };
        if !block.is_null() {
            grew(n as isize - l.size() as isize, 1);
        }
        block
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Sets the peak to the live heap and the count of allocations to 0, and
/// gives the live heap.
fn reset_peak() -> isize {
    let now = LIVE.load(Ordering::Relaxed);
    PEAK.store(now, Ordering::Relaxed);
    ALLOCS.store(0, Ordering::Relaxed);
    now
}

/// The peak above `start` in MiB and the count of allocations since the
/// reset.
fn peak_above(start: isize) -> String {
    format!(
        "peak {:.1} MiB, {} allocations",
        (PEAK.load(Ordering::Relaxed) - start) as f64 / (1024.0 * 1024.0),
        ALLOCS.load(Ordering::Relaxed)
    )
}

fn out(line: String) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{line}");
    let _ = o.flush();
}

fn env_num(k: &str, default: usize) -> usize {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn span() -> SourceSpan {
    SourceSpan::new("bench", 1, 1)
}

/// The router ID and the loopback address of router `i`.
fn loopback(i: usize) -> Ipv4Addr {
    Ipv4Addr::from(0x0A00_0001 + i as u32)
}

/// The 2 ends of the /31 of link `k`.
fn link(k: usize) -> (Ipv4Addr, Ipv4Addr) {
    let base = 0x0A80_0000 + 2 * k as u32;
    (Ipv4Addr::from(base), Ipv4Addr::from(base + 1))
}

fn interface(
    name: String,
    addr: Ipv4Addr,
    len: u8,
    network: NetworkType,
    cost: u32,
) -> OspfInterface {
    OspfInterface {
        name,
        area: BACKBONE,
        address: Some((IpAddr::V4(addr), len)),
        unnumbered: false,
        secondaries: Vec::new(),
        cost: Some(cost),
        bandwidth_kbps: None,
        network,
        loopback: network == NetworkType::Loopback,
        passive: false,
        priority: 1,
        mtu: None,
        mtu_ignore: false,
        mtu_cap: None,
        up: true,
        span: span(),
    }
}

/// The OSPF inputs of a grid or a star, with the same link costs.
fn area(routers: usize, columns: usize, star: bool) -> BTreeMap<String, RouterInput> {
    let mut interfaces: Vec<Vec<OspfInterface>> = (0..routers)
        .map(|i| {
            vec![interface(
                "lo0".to_string(),
                loopback(i),
                32,
                NetworkType::Loopback,
                1,
            )]
        })
        .collect();
    let mut k = 0;
    let mut connect = |i: usize, j: usize| {
        let (a, b) = link(k);
        interfaces[i].push(interface(
            format!("eth{k}"),
            a,
            31,
            NetworkType::PointToPoint,
            10,
        ));
        interfaces[j].push(interface(
            format!("eth{k}"),
            b,
            31,
            NetworkType::PointToPoint,
            10,
        ));
        k += 1;
    };
    if star {
        for j in 1..routers {
            connect(0, j);
        }
    } else {
        for i in 0..routers {
            if i % columns + 1 < columns && i + 1 < routers {
                connect(i, i + 1);
            }
            if columns < routers - i {
                connect(i, i + columns);
            }
        }
    }
    interfaces
        .into_iter()
        .enumerate()
        .map(|(i, interfaces)| {
            let process = Process {
                version: Version::V2,
                vrf: "default".to_string(),
                process: "1".to_string(),
                router_id: Some(loopback(i)),
                reference_bandwidth_mbps: None,
                max_paths: None,
                areas: BTreeMap::from([(
                    BACKBONE,
                    Area {
                        kind: AreaType::Normal,
                        no_summary: false,
                        default_cost: None,
                        span: span(),
                    },
                )]),
                interfaces,
                redistribute: Vec::new(),
                default_originate: None,
                passive_default: false,
                unhandled: Vec::new(),
                span: span(),
            };
            let input = RouterInput::new(
                RouterConfig {
                    processes: vec![process],
                },
                Platform::Nxos,
            );
            (format!("r{i:05}"), input)
        })
        .collect()
}

#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn main() {
    // The heap stays counted or not counted for the whole run, so a free
    // after the switch matches its allocation.
    COUNT.store(env_num("RSIM_OSPF_COUNT", 1) != 0, Ordering::Relaxed);
    run::report(
        "ospf_area",
        COUNT.load(Ordering::Relaxed),
        cfg!(feature = "bgp-metrics"),
    );
    let routers = env_num("RSIM_OSPF_ROUTERS", 1000).max(1);
    let columns = env_num("RSIM_OSPF_COLUMNS", 32).max(1);
    let threads = env_num("RSIM_OSPF_THREADS", threads_for(routers));
    let shape = std::env::var("RSIM_OSPF_SHAPE").unwrap_or_else(|_| "grid".into());
    let layout = match shape.as_str() {
        "grid" => format!("in {columns} columns"),
        "star" => "in a star".to_string(),
        _ => panic!("RSIM_OSPF_SHAPE must be grid or star"),
    };
    let inputs = area(routers, columns, shape == "star");

    let start = reset_peak();
    let t = Instant::now();
    let built = build(&inputs);
    out(format!(
        "ospf area: {routers} routers {layout}, build of {} databases in {:.3} s, {}",
        built.databases.len(),
        t.elapsed().as_secs_f64(),
        peak_above(start)
    ));

    let profile = OspfProfile::of(Platform::Nxos);
    let jobs: Vec<(&Database, RouterId, OspfProfile)> = built
        .databases
        .values()
        .filter_map(|db| db.router_id.map(|rid| (db, rid, profile)))
        .collect();

    let start = reset_peak();
    let t = Instant::now();
    let sequential = compute_all(&jobs, 1);
    let routes: usize = sequential.iter().map(|c| c.routes.len()).sum();
    out(format!(
        "ospf area: shortest paths of {} routers on 1 thread, {routes} routes in {:.3} s, {}",
        jobs.len(),
        t.elapsed().as_secs_f64(),
        peak_above(start)
    ));

    let start = reset_peak();
    let t = Instant::now();
    let parallel = compute_all(&jobs, threads);
    out(format!(
        "ospf area: shortest paths of {} routers on {threads} threads in {:.3} s, {}",
        jobs.len(),
        t.elapsed().as_secs_f64(),
        peak_above(start)
    ));
    // These checks run after measurement. Count every speaker, including
    // isolated roots, and compare the selected paths with the wire layout.
    assert_eq!(jobs.len(), inputs.len());
    assert_eq!(sequential.len(), inputs.len());
    let by_root = sequential
        .iter()
        .map(|c| (c.router_id, c))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(by_root.len(), routers);
    for i in 0..routers {
        let c = by_root[&loopback(i)];
        assert_eq!(c.version, Version::V2);
        assert!(c.gaps.is_empty(), "{i} {:?}", c.gaps);
        assert_eq!(c.router_costs.len(), routers - 1, "{i}");
    }
    for source in [0, routers / 2, routers - 1] {
        let c = by_root[&loopback(source)];
        for destination in [0, routers / 2, routers - 1] {
            if source == destination {
                continue;
            }
            let star = shape == "star";
            let distance = |i: usize, j: usize| {
                if star {
                    usize::from(i != j) * (1 + usize::from(i != 0 && j != 0))
                } else {
                    (i / columns).abs_diff(j / columns) + (i % columns).abs_diff(j % columns)
                }
            };
            let hops = distance(source, destination);
            let cost = 10 * u32::try_from(hops).unwrap();
            let rid = loopback(destination);
            assert_eq!(c.router_costs[&(BACKBONE, rid)], cost);
            let route = c.route(rsim_core::Prefix::host(IpAddr::V4(rid))).unwrap();
            assert_eq!(
                (route.path_type, route.metric),
                (rsim_routing::ospf::PathType::IntraArea, cost + 1)
            );
            assert!(route.unknown.is_none());
            let mut first = Vec::new();
            for neighbor in 0..routers {
                if distance(source, neighbor) != 1 || 1 + distance(neighbor, destination) != hops {
                    continue;
                }
                let near = source.min(neighbor);
                let far = source.max(neighbor);
                let k = if star {
                    far - 1
                } else {
                    // Count the horizontal and vertical /31s in the
                    // preceding cells, then the right edge in this cell.
                    let before = near - near / columns + near.min(routers.saturating_sub(columns));
                    before + usize::from(far - near == columns && near % columns + 1 < columns)
                };
                let (low, high) = link(k);
                first.push(IpAddr::V4(if neighbor == near { low } else { high }));
            }
            first.sort();
            assert!(!first.is_empty());
            let mut actual = route
                .next_hops
                .iter()
                .map(|hop| hop.gateway)
                .collect::<Vec<_>>();
            actual.sort();
            assert_eq!(actual, first, "{shape} {source} -> {destination}");
        }
    }
    assert!(
        parallel == sequential,
        "the 2 runs give the same calculations"
    );
}
