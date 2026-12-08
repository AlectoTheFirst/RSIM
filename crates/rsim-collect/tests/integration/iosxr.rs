//! Collection cycles of an IOS XR router on the fake transport, with the
//! synthetic answers in `tests/fixtures/iosxr/`.

use std::sync::Arc;
use std::time::Duration;

use rsim_collect::fake::FakeTransport;
use rsim_collect::iosxr::{IPV6_NEIGHBORS, IosxrSource, RIB_IPV6, sections};
use rsim_collect::*;
use rsim_store::{SectionStatus, Snapshot, Store};

use crate::keys;

const T0: u64 = 1_700_000_000_000;

fn fixture(name: &str) -> String {
    let p = format!("{}/tests/fixtures/iosxr/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn router() -> Device {
    Device {
        id: "x1".into(),
        vendor: Vendor::Iosxr,
        address: "192.0.2.10".into(),
        credential: "lab".into(),
        site: None,
        capture_bgp: Default::default(),
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    }
}

/// The fixture of each section that has one. The other commands are
/// refused as on a router with no such feature.
fn file(section: &str) -> Option<&'static str> {
    Some(match section {
        "config" => "config.txt",
        "version" => "version.txt",
        "interfaces" => "interfaces.txt",
        "lldp" => "lldp.txt",
        "vrfs" => "vrfs.txt",
        "rib" => "rib.txt",
        _ => return None,
    })
}

fn command(section: &str) -> String {
    sections()
        .into_iter()
        .find(|s| s.name == section)
        .unwrap()
        .command
}

fn set(t: &FakeTransport, section: &str, text: &str) {
    t.reply("x1", &command(section), Ok(text.as_bytes().to_vec()));
}

fn load(t: &FakeTransport) {
    for s in sections() {
        match file(s.name) {
            Some(f) => set(t, s.name, &fixture(f).replace("HOST", "x1")),
            None => t.reply(
                "x1",
                &s.command,
                Err(TransportError::Command(
                    "% Invalid input detected at '^' marker.".into(),
                )),
            ),
        }
    }
}

struct Env {
    _dir: tempfile::TempDir,
    t: Arc<FakeTransport>,
    c: Collector,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(1)));
    load(&t);
    let store = Store::open(dir.path(), keys::keys()).unwrap();
    let c = Collector::new(
        store,
        Box::new(vec![router()]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(IosxrSource::new(t.clone())));
    Env { _dir: dir, t, c }
}

fn latest(e: &Env) -> Snapshot {
    e.c.store().latest().unwrap().unwrap()
}

fn status(e: &Env, section: &str) -> SectionStatus {
    latest(e).devices["x1"]
        .sections
        .iter()
        .find(|s| s.name == section)
        .unwrap()
        .status
        .clone()
}

#[tokio::test(start_paused = true)]
async fn the_first_cycle_keeps_each_text_answer() {
    let mut e = env();
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some() && r.failed.is_empty(), "{r:?}");
    for s in ["config", "version", "interfaces", "lldp", "vrfs", "rib"] {
        assert_eq!(status(&e, s), SectionStatus::Fresh, "{s}");
    }
    for s in ["cdp", "arp", "inventory", "hsrp", "vrrp"] {
        assert!(matches!(status(&e, s), SectionStatus::Absent { .. }), "{s}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_ipv6_sections_keep_their_answers_and_an_age_makes_no_snapshot() {
    let mut e = env();
    e.c.run_cycle().await.unwrap();
    for s in [RIB_IPV6, IPV6_NEIGHBORS] {
        assert!(matches!(status(&e, s), SectionStatus::Absent { .. }), "{s}");
    }
    let nd = fixture("ipv6_neighbors.txt");
    set(&e.t, RIB_IPV6, &fixture("rib_ipv6.txt"));
    set(&e.t, IPV6_NEIGHBORS, &nd);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
    for s in [RIB_IPV6, IPV6_NEIGHBORS] {
        assert_eq!(status(&e, s), SectionStatus::Fresh, "{s}");
    }
    set(&e.t, IPV6_NEIGHBORS, &nd.replace(" 45 0000", " 61 0000"));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_none());
    set(
        &e.t,
        IPV6_NEIGHBORS,
        &nd.replace("5311  REACH", "5399  REACH"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
}

#[tokio::test(start_paused = true)]
async fn the_time_lines_make_no_snapshot_and_a_config_change_makes_one() {
    let mut e = env();
    let first = e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let swap = |f: &str, a: &str, b: &str| fixture(f).replace("HOST", "x1").replace(a, b);
    let later = |f: &str| {
        let mut t = swap(f, "10:00:00.000", "10:01:00.000");
        for (a, b) in [
            ("3w2d", "3w3d"),
            ("2 days, 4 hours, 1 minute", "2 days, 4 hours, 2 minutes"),
            ("123456 packets input", "123999 packets input"),
            ("3 packets/sec", "7 packets/sec"),
            ("Received 12 broadcast", "Received 19 broadcast"),
            ("Output 2 broadcast", "Output 5 broadcast"),
            ("Last input 00:00:00", "Last input 00:00:01"),
            ("Age: 17", "Age: 47"),
            (
                "reliability 255/255, txload 0/255, rxload 0/255",
                "reliability 254/255, txload 9/255, rxload 12/255",
            ),
        ] {
            t = t.replace(a, b);
        }
        t
    };
    for (s, f) in [
        ("config", "config.txt"),
        ("version", "version.txt"),
        ("rib", "rib.txt"),
        ("interfaces", "interfaces.txt"),
        ("lldp", "lldp.txt"),
    ] {
        set(&e.t, s, &later(f));
    }
    set(
        &e.t,
        "config",
        &swap("config.txt", "10:00:00.000", "10:01:00.000").replace("09:58:12", "10:00:59"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, None, "{r:?}");
    assert_eq!(latest(&e).manifest.cycle, first);

    set(
        &e.t,
        "config",
        &swap("config.txt", "description to-core", "description to-core-2"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
    set(
        &e.t,
        "rib",
        &swap("rib.txt", "via 198.51.100.254", "via 198.51.100.253"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
}
