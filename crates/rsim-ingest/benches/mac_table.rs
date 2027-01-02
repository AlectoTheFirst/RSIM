//! The twin of 1 NX-OS switch with `RSIM_MAC_ROWS` collected MAC rows
//! (default 50,000) in VLAN 300 on the 48 access ports Ethernet3/1 to
//! Ethernet3/48, on the config and the sections of the NX-OS test fixture
//! with the SVI Vlan300 203.0.113.129/25, the collected MAC of the SVI, 3 ARP
//! rows of the SVI and 1 IPv6 neighbour row of the SVI in 2001:db8:300::/64
//! for the MAC of each MAC row. The ARP rows are 203.0.113.140 with the MAC
//! of the first row on Ethernet3/1, 203.0.113.150 with the MAC of the last
//! row, and 203.0.113.160 with a MAC that the table does not hold. Each MAC
//! row is a placed host.
//!
//! The benchmark prints the time and the peak heap of the assembly of the
//! estate and of the twin build, the live heap of the twin and of the
//! process, the count of the entries of the MAC lookup `leaf1/mac` in VLAN
//! 300 and of the endpoints, and the time, the peak heap and the size of
//! the answer of each query: a path query with no reply from 203.0.113.140
//! at Ethernet3/1 to 203.0.113.150, a path query with no reply from
//! 203.0.113.140 at Vlan300 to 203.0.113.160, and the untagged TCP frames to
//! each destination MAC from the function `leaf1/port/Ethernet3/1/in`
//! through each function that they reach, with the heap that the ends of
//! the walk keep. The walk runs with at most [`WALK_ROWS`] rows or with
//! `RSIM_MAC_WALK=1`. The time of a query is the median of `RSIM_MAC_RUNS` runs
//! (default 11). A counting global allocator measures the heap. The
//! benchmark stops with an error when the MAC lookup or the ingress of
//! Ethernet3/1 is missing, when a path query does not run, and when the
//! path query to 203.0.113.150 has a verdict other than `Deliver`.

// The global allocator needs `unsafe`. It is only in this benchmark binary.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::{Duration, Instant};

use rsim_core::{
    Branch, BridgeDomainId, Context, FlowState, FunctionId, Header, Mac, Outcome, PROTO_TCP,
    PacketSet, SetSpec, VerdictKind,
};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_functions::MacLookup;
use rsim_ingest::collected::{Collected, LinkRow, MacRow, NeighbourRow, row_span};
use rsim_ingest::estate::{Input, assemble};

struct Counting;

static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

fn grow(n: isize) {
    let now = LIVE.fetch_add(n, Ordering::Relaxed) + n;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: All blocks belong to System. The counters never inspect the
// blocks or change their layout, alignment or ownership.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid nonzero layout.
        let block = unsafe { System.alloc(l) };
        if !block.is_null() {
            grow(l.size() as isize);
        }
        block
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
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
            grow(n as isize - l.size() as isize);
        }
        block
    }
}

#[global_allocator]
static A: Counting = Counting;

const PORTS: usize = 48;
const VLAN: u16 = 300;
const DEVICE: &str = "leaf1";
const INGRESS: &str = "Ethernet3/1";
const SVI: &str = "Vlan300";
const SOURCE: &str = "203.0.113.140";
const TO_LAST: &str = "203.0.113.150";
const TO_ABSENT: &str = "203.0.113.160";
/// The MAC of [`TO_ABSENT`].
const ABSENT: Mac = Mac([0x02, 0xfe, 0x00, 0x00, 0x00, 0x01]);
/// The collected MAC of the SVI.
const SVI_MAC: &str = "00:00:5e:00:53:01";
/// The most functions of one way of the walk.
const DEPTH: usize = 12;
/// The most rows of a walk with no `RSIM_MAC_WALK=1`.
const WALK_ROWS: usize = 10_000;

const CONFIG: &[u8] = include_bytes!("../tests/fixtures/nxos/leaf1-running-config.txt");
const SECTIONS: [(&str, &[u8]); 5] = [
    (
        "interfaces",
        include_bytes!("../tests/fixtures/nxos/interfaces.json"),
    ),
    ("hsrp", include_bytes!("../tests/fixtures/nxos/hsrp.json")),
    ("vrrp", include_bytes!("../tests/fixtures/nxos/vrrp.json")),
    ("lldp", include_bytes!("../tests/fixtures/nxos/lldp.json")),
    (
        "version",
        include_bytes!("../tests/fixtures/nxos/version.json"),
    ),
];

fn env(k: &str, default: usize) -> usize {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn out(line: String) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{line}");
    let _ = o.flush();
}

fn ms(d: Duration) -> String {
    format!("{:.3} ms", d.as_secs_f64() * 1000.0)
}

fn mib(bytes: isize) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// The result of `f`, its time, and the peak heap above the live heap at
/// its start.
fn measure<T>(f: impl FnOnce() -> T) -> (T, Duration, isize) {
    let start = LIVE.load(Ordering::Relaxed);
    PEAK.store(start, Ordering::Relaxed);
    let t = Instant::now();
    let v = f();
    let d = t.elapsed();
    (v, d, PEAK.load(Ordering::Relaxed) - start)
}

/// The median time of `runs` runs of `f`.
fn median<T>(runs: usize, f: impl Fn() -> T) -> Duration {
    let mut times: Vec<Duration> = (0..runs)
        .map(|_| {
            let t = Instant::now();
            let v = f();
            let d = t.elapsed();
            drop(v);
            d
        })
        .collect();
    times.sort();
    times[runs / 2]
}

/// The locally administered MAC of the row `r`.
fn mac_of(r: usize) -> Mac {
    Mac([
        0x02,
        0x00,
        (r >> 24) as u8,
        (r >> 16) as u8,
        (r >> 8) as u8,
        r as u8,
    ])
}

fn mac_text(m: Mac) -> String {
    let b = m.0;
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The config of the fixture with VLAN 300, its SVI and the access ports
/// Ethernet3/1 to Ethernet3/48 of VLAN 300.
fn config() -> Vec<u8> {
    let mut added = format!(
        "vlan {VLAN}\n\ninterface Vlan{VLAN}\n  no shutdown\n  ip address 203.0.113.129/25\n\n"
    );
    for p in 1..=PORTS {
        added.push_str(&format!(
            "interface Ethernet3/{p}\n  switchport\n  switchport access vlan {VLAN}\n  no shutdown\n\n"
        ));
    }
    added.push_str("interface mgmt0\n");
    String::from_utf8(CONFIG.to_vec())
        .unwrap()
        .replacen("interface mgmt0\n", &added, 1)
        .into_bytes()
}

fn sections() -> BTreeMap<String, (Vec<u8>, String)> {
    SECTIONS
        .iter()
        .map(|(n, b)| (n.to_string(), (b.to_vec(), format!("{DEVICE}/{n}"))))
        .collect()
}

/// The IPv6 address of the host of the row `r` in 2001:db8:300::/64.
fn v6_of(r: usize) -> String {
    let base = u128::from("2001:db8:300::".parse::<std::net::Ipv6Addr>().unwrap());
    std::net::Ipv6Addr::from(base | (1 << 32) | r as u128).to_string()
}

/// The MAC rows, the row `r` on the port Ethernet3/(r % 48 + 1), the MAC of
/// the SVI, the ARP rows of the SVI and a neighbour row of the SVI for the
/// MAC of each row.
fn collected(rows: usize) -> Collected {
    let ports: Vec<Arc<str>> = (1..=PORTS)
        .map(|p| Arc::from(format!("Eth3/{p}")))
        .collect();
    let dynamic: Arc<str> = Arc::from("dynamic");
    let macs = (0..rows)
        .map(|r| MacRow {
            vlan: u64::from(VLAN),
            mac: mac_text(mac_of(r)).as_str().into(),
            port: Some(ports[r % PORTS].clone()),
            kind: Some(dynamic.clone()),
            span: row_span(DEVICE, "mac_table", "b1", r as u64),
        })
        .collect();
    let svi: Arc<str> = Arc::from(format!("Vlan{VLAN}"));
    let arp = [
        (SOURCE, mac_of(0)),
        (TO_LAST, mac_of(rows.saturating_sub(1))),
        (TO_ABSENT, ABSENT),
    ];
    let v6: Vec<(String, Mac)> = (0..rows).map(|r| (v6_of(r), mac_of(r))).collect();
    let neighbours = arp
        .iter()
        .map(|(a, m)| (a.to_string(), *m))
        .chain(v6)
        .enumerate()
        .map(|(i, (a, m))| NeighbourRow {
            interface: svi.clone(),
            ip: a.as_str().into(),
            mac: Some(mac_text(m).as_str().into()),
            state: None,
            span: row_span(DEVICE, "neighbours", "b2", i as u64),
        })
        .collect();
    let links = vec![LinkRow {
        interface: svi,
        mac: Some(SVI_MAC.into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span(DEVICE, "links", "b4", 0),
    }];
    Collected {
        macs,
        neighbours,
        links,
        ..Collected::default()
    }
}

fn path(t: &Twin, ingress: &str, dst: &str) -> Query {
    let h = Header::request(ip(SOURCE), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Query::path(t, &h)
        .with_ingress(DEVICE, ingress)
        .without_reply()
}

/// The count of each text of `words`.
fn counts(words: impl IntoIterator<Item = String>) -> String {
    let mut n: BTreeMap<String, usize> = BTreeMap::new();
    for w in words {
        *n.entry(w).or_default() += 1;
    }
    n.iter()
        .map(|(v, c)| format!("{v} {c}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Verify all generated owners and individual lookup decisions outside timing.
fn mac_entries(t: &Twin, rows: usize) -> usize {
    use rsim_core::{Attr, NetFunction, PortId};
    let id = FunctionId::new(format!("{DEVICE}/mac"));
    let f = t
        .function(&id)
        .unwrap_or_else(|| panic!("no function {id}"));
    let f: &dyn std::any::Any = &**f;
    let f = f
        .downcast_ref::<MacLookup>()
        .unwrap_or_else(|| panic!("{id} is no MAC lookup"));
    let bd = BridgeDomainId::new(format!("{DEVICE}/vlan{VLAN}"));
    let entries = f.tables.entries(&bd);
    assert_eq!(entries.len(), rows + 1);
    let (svi, owner) = &entries[0];
    assert_eq!(*svi, SVI_MAC.parse::<Mac>().unwrap());
    assert_eq!(owner.port, PortId::new("svi/Vlan300"));
    for (r, (mac, entry)) in entries.iter().skip(1).enumerate() {
        let [a, b, c, d] = (r as u32).to_be_bytes();
        assert_eq!(*mac, Mac([2, 0, a, b, c, d]));
        assert_eq!(
            entry.port,
            PortId::new(format!("Ethernet3/{}", r % PORTS + 1))
        );
        assert_eq!(entry.spans, [row_span(DEVICE, "mac_table", "b1", r as u64)]);
    }
    let ctx = Context {
        bridge_domain: Attr::Known(bd),
        ingress_port: Attr::Known(PortId::new(INGRESS)),
        ..Context::default()
    };
    for r in [0, rows / 2, rows - 1] {
        let input = PacketSet::from_spec(
            &t.arena(None),
            &SetSpec {
                dst_mac: Some(vec![mac_of(r)]),
                ..SetSpec::default()
            },
        )
        .set_vlan(None);
        let out = f.apply(&input, &ctx, &FlowState::default());
        let target = r % PORTS + 1;
        assert_eq!(out.len(), 1, "row {r}");
        assert_eq!(out[0].packets, input);
        assert_eq!(
            out[0].outcome,
            if target == 1 {
                Outcome::Drop
            } else {
                Outcome::Forward(FunctionId::new(format!(
                    "{DEVICE}/port/Ethernet3/{target}/out"
                )))
            }
        );
    }
    entries.len()
}

/// The answer of the path query from `ingress` to `dst`. The benchmark
/// stops when the query does not run or when a verdict is not `want`.
fn run_path(
    t: &Twin,
    name: &str,
    runs: usize,
    (ingress, dst): (&str, &str),
    want: Option<VerdictKind>,
) {
    let ex = Executor::new(t);
    let (a, first, peak): (Answer, _, _) =
        measure(|| ex.run(&path(t, ingress, dst)).expect("the query runs"));
    let later = median(runs, || {
        ex.run(&path(t, ingress, dst)).expect("the query runs")
    });
    out(format!(
        "{name}: first {}, median {}, peak heap {}, {} branches, verdicts {}",
        ms(first),
        ms(later),
        mib(peak),
        a.branch_count(),
        counts(a.branches().map(|b| format!("{:?}", b.verdict.kind())))
    ));
    if let Some(want) = want {
        for b in a.branches() {
            assert!(
                b.verdict.kind() == want,
                "{name}: verdict {:?}, steps {:#?}",
                b.verdict.kind(),
                b.steps
                    .iter()
                    .map(|s| format!("{} {}", s.function, s.reason.detail))
                    .collect::<Vec<_>>()
            );
        }
    }
}

/// The branches at the ends of the ways from the function `start`: a
/// branch that does not forward, and a branch at the function `DEPTH` of
/// its way.
fn walk(t: &Twin, start: &str, input: PacketSet) -> Vec<Branch> {
    let mut ends = Vec::new();
    let mut todo = vec![(
        FunctionId::new(start),
        1,
        input,
        Context::default(),
        FlowState::default(),
    )];
    while let Some((id, depth, set, ctx, state)) = todo.pop() {
        let f = t
            .function(&id)
            .unwrap_or_else(|| panic!("no function {id}"));
        for b in f.apply(&set, &ctx, &state) {
            match &b.outcome {
                Outcome::Forward(next) if depth < DEPTH => {
                    todo.push((
                        next.clone(),
                        depth + 1,
                        b.packets.clone(),
                        b.ctx.clone(),
                        b.state.clone(),
                    ));
                }
                _ => ends.push(b),
            }
        }
    }
    ends
}

/// The untagged TCP frames to each destination MAC.
fn each_mac(t: &Twin) -> PacketSet {
    let spec = SetSpec {
        protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
        ..SetSpec::default()
    };
    PacketSet::from_spec(&t.arena(None), &spec).set_vlan(None)
}

fn run_walk(t: &Twin, name: &str, runs: usize) {
    let start = format!("{DEVICE}/port/{INGRESS}/in");
    let before = LIVE.load(Ordering::Relaxed);
    let (ends, first, peak) = measure(|| walk(t, &start, each_mac(t)));
    let kept = LIVE.load(Ordering::Relaxed) - before;
    let kinds = counts(ends.iter().map(|b| {
        let text = format!("{:?}", b.outcome);
        text.split(['(', ' ', '{'])
            .next()
            .unwrap_or_default()
            .to_string()
    }));
    let count = ends.len();
    drop(ends);
    let later = median(runs, || walk(t, &start, each_mac(t)));
    out(format!(
        "{name}: first {}, median {}, peak heap {}, kept heap {}, {count} ends, outcomes {kinds}",
        ms(first),
        ms(later),
        mib(peak),
        mib(kept),
    ));
}

fn main() {
    // `cargo bench` passes `--bench`; there are no options to parse.
    let rows = env("RSIM_MAC_ROWS", 50_000);
    assert!(rows > 0, "a destination row is required");
    let runs = env("RSIM_MAC_RUNS", 11).max(1);
    out(format!(
        "1 NX-OS switch, {rows} MAC rows in VLAN {VLAN} on {PORTS} ports"
    ));
    let (config, sections, collected) = (config(), sections(), collected(rows));
    out(format!(
        "live heap of the inputs: {}",
        mib(LIVE.load(Ordering::Relaxed))
    ));

    let (estate, d, peak) = measure(|| {
        assemble(vec![Input::Nxos {
            name: DEVICE.into(),
            config,
            file: format!("{DEVICE}/config@000000000000"),
            collected,
            sections,
        }])
    });
    out(format!("assembly: {}, peak heap {}", ms(d), mib(peak)));
    for n in estate.notes.get(DEVICE).into_iter().flatten() {
        out(format!("note: {n}"));
    }
    let builder = estate.builder;
    let before = LIVE.load(Ordering::Relaxed);
    let (twin, d, peak) = measure(|| builder.build().expect("the twin builds"));
    out(format!(
        "twin build: {}, peak heap {}, {} functions",
        ms(d),
        mib(peak),
        twin.function_count()
    ));
    out(format!(
        "live heap of the twin after the build: {}",
        mib(LIVE.load(Ordering::Relaxed) - before)
    ));

    out(format!(
        "live heap after the build: {}",
        mib(LIVE.load(Ordering::Relaxed))
    ));
    out(format!(
        "MAC entries of {DEVICE}/mac in VLAN {VLAN}: {}, endpoints {}",
        mac_entries(&twin, rows),
        twin.endpoints().count()
    ));

    assert!(
        twin.ingress(&DEVICE.into(), &INGRESS.into()).is_some(),
        "{DEVICE} {INGRESS} has no ingress function"
    );
    run_path(
        &twin,
        "path to the MAC of the last row",
        runs,
        (INGRESS, TO_LAST),
        Some(VerdictKind::Deliver),
    );
    run_path(
        &twin,
        "path from Vlan300 to a MAC not in the table",
        runs,
        (SVI, TO_ABSENT),
        None,
    );
    if rows <= WALK_ROWS || env("RSIM_MAC_WALK", 0) == 1 {
        run_walk(&twin, "frames to each destination MAC", runs);
    } else {
        out(format!(
            "walk of each destination MAC: not run above {WALK_ROWS} rows, set RSIM_MAC_WALK=1"
        ));
    }
}
