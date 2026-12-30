//! Optional coordinator timings. Sum exclusive durations by phase, including
//! worker waits in solving. Retain only totals and four WAN prefixes.
use rsim_routing::bgp::converge::search_metrics::{self, Phase};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Report {
    stack: Vec<&'static str>,
    start: Option<Instant>,
    elapsed: BTreeMap<&'static str, Duration>,
    round: usize,
    groups: BTreeMap<(usize, Ipv4Addr, &'static str), usize>,
}

thread_local! {
    static REPORT: RefCell<Report> = RefCell::new(Report::default());
}

fn record(event: Phase) {
    if let Phase::Group(key, status) = event {
        if let IpAddr::V4(ip) = key.prefix.addr()
            && key.prefix.len() == 31
            && matches!(
                ip.octets(),
                [10, 19, 0, 0 | 2] | [10, 250, 0, 0] | [10, 16, 0, 2]
            )
        {
            REPORT.with_borrow_mut(|r| *r.groups.entry((r.round, ip, status)).or_default() += 1);
        }
        return;
    }
    REPORT.with_borrow_mut(|r| {
        let now = Instant::now();
        if let Some(phase) = r.stack.last() {
            *r.elapsed.entry(phase).or_default() += now - r.start.unwrap();
        }
        match event {
            Phase::Enter(name) => {
                if name == "bgp_inputs" {
                    r.round += 1;
                }
                r.stack.push(name);
            }
            Phase::Leave => {
                r.stack.pop().unwrap();
            }
            Phase::Group(..) => unreachable!(),
        }
        r.start = Some(now);
    });
}

pub fn begin(counted: bool) {
    if !counted && std::env::var("RSIM_ROUTING_PHASES").as_deref() == Ok("1") {
        search_metrics::observe(Some(record));
    }
}

pub fn finish(label: &str) {
    search_metrics::observe(None);
    let r = REPORT.take();
    assert!(r.stack.is_empty());
    for (phase, duration) in r.elapsed {
        println!("{label} routing_phase={phase} ns={}", duration.as_nanos());
    }
    for ((round, addr, status), count) in r.groups {
        println!("{label} round={round} prefix={addr}/31 status={status} count={count}");
    }
}
