//! The parse of an IOS-XR `show route vrf all ipv4` of 100,000 routes with the
//! template that the crate carries.

use std::fmt::Write;
use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use rsim_textfsm::{Field, Item, Library, Template};

#[allow(unsafe_code)]
#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;

const ROUTES: usize = 100_000;

/// The host routes of the three documentation networks.
fn hosts() -> impl Iterator<Item = String> {
    ["192.0.2", "198.51.100", "203.0.113"]
        .into_iter()
        .flat_map(|net| (0..256).map(move |host| format!("{net}.{host}")))
}

/// A route table of `ROUTES` routes in VRFs of 768 host routes each. Each
/// fourth route has a second path on a continuation line.
fn route_table() -> String {
    let mut text = String::new();
    let mut routes = 0;
    let mut vrf = 0;
    while routes < ROUTES {
        vrf += 1;
        writeln!(text, "\nVRF: TENANT{vrf:04}\n").unwrap();
        text.push_str(
            "Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path\n       \
             O - OSPF, IA - OSPF inter area, L - local, (!) - FRR Backup path\n\n\
             Gateway of last resort is not set\n\n",
        );
        for host in hosts().take(ROUTES - routes) {
            writeln!(
                text,
                "O    {host}/32 [110/20] via 198.51.100.1, 2d03h, GigabitEthernet0/0/0/1"
            )
            .unwrap();
            if routes % 4 == 0 {
                text.push_str(
                    "                 [110/20] via 198.51.100.5, 2d03h, GigabitEthernet0/0/0/2\n",
                );
            }
            routes += 1;
        }
    }
    text
}

fn traced_lists(c: &mut Criterion) {
    let template = Template::parse(
        "Value Filldown VRF (\\S+)\nValue Required PREFIX (\\S+)\nValue List NEXT (\\S+)\n\nStart\n  ^vrf ${VRF}\n  ^route ${PREFIX}\n  ^via ${NEXT}\n  ^end -> Record\n",
    ).unwrap();
    let mut group = c.benchmark_group("textfsm_lists");
    let count = 16_384;
    for (name, complete, partial) in [
        ("complete", true, false),
        ("discarded", false, false),
        ("partial", true, true),
    ] {
        let mut text = String::from("vrf red\n");
        if complete {
            text.push_str("route 192.0.2.0/24\n");
        }
        for i in 0..count {
            writeln!(text, "via 198.51.100.{}", i % 256).unwrap();
            if partial && i % 4 == 0 {
                text.push_str("unread continuation\n");
            }
        }
        text.push_str("end\n");
        let warm = template.parse_traced(&text).unwrap();
        assert_eq!(warm.table.records.len(), usize::from(complete));
        let unread = if partial {
            count / 4
        } else if complete {
            0
        } else {
            count
        };
        assert_eq!(warm.unread.len(), unread);
        if complete {
            let entries = (0..count)
                .map(|i| Item::Text(format!("198.51.100.{}", i % 256)))
                .collect();
            assert_eq!(
                warm.table.records[0],
                [
                    Field::Text("red".into()),
                    Field::Text("192.0.2.0/24".into()),
                    Field::List(entries)
                ]
            );
        }
        for (i, gap) in warm.unread.iter().enumerate() {
            assert_eq!(gap.line, if partial { 4 + 5 * i } else { 2 + i });
            assert_eq!(gap.unmatched, partial);
            assert_eq!(
                gap.text,
                if partial {
                    "unread continuation".into()
                } else {
                    format!("via 198.51.100.{}", i % 256)
                }
            );
        }
        drop(warm);
        if std::env::var_os("RSIM_TEXTFSM_HEAP").is_some() {
            capped::COUNT.store(true, Ordering::Relaxed);
            let start = capped::reset_peak();
            let trace = template.parse_traced(&text).unwrap();
            let peak = capped::PEAK.load(Ordering::Relaxed) - start;
            let held = capped::LIVE.load(Ordering::Relaxed) - start;
            capped::COUNT.store(false, Ordering::Relaxed);
            println!(
                "{name} items={count} unread={} peak_bytes={peak} retained_bytes={held}",
                trace.unread.len()
            );
        }
        group.bench_function(name, |b| {
            b.iter(|| template.parse_traced(black_box(&text)).unwrap())
        });
    }
    group.finish();
}

fn bench(c: &mut Criterion) {
    capped::COUNT.store(false, Ordering::Relaxed);
    traced_lists(c);
    let library = Library::builtin().expect("the built-in templates read");
    let (_, template) = library
        .find("cisco_xr", "show route vrf all ipv4")
        .expect("the route template is indexed");
    let text = route_table();
    let table = template.parse_text(&text).expect("the route table parses");
    assert_eq!(table.records.len(), ROUTES + ROUTES / 4);
    let mut records = table.records.iter();
    for route in 0..ROUTES {
        let network = ["192.0.2", "198.51.100", "203.0.113"][route / 256 % 3];
        let host = format!("{network}.{}", route % 256);
        for path in 0..=usize::from(route % 4 == 0) {
            let row = records.next().unwrap();
            assert_eq!(row[0], Field::Text(format!("TENANT{:04}", route / 768 + 1)));
            assert_eq!(row[2], Field::Text(host.clone()));
            assert_eq!(row[3], Field::Text("32".into()));
            assert_eq!(
                row[7],
                Field::Text(["198.51.100.1", "198.51.100.5"][path].into())
            );
            assert_eq!(
                row[8],
                Field::Text(format!("GigabitEthernet0/0/0/{}", path + 1))
            );
        }
    }
    assert!(records.next().is_none());

    let mut group = c.benchmark_group("textfsm");
    group
        .sample_size(10)
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(5));
    group.bench_function("xr_show_route_100k", |b| {
        b.iter(|| template.parse_text(black_box(&text)).unwrap())
    });
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
