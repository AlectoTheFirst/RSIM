//! The OSPF sections of NX-OS, IOS XE, IOS XR and VyOS on the fake transport, and
//! the change hash of the IOS XE, IOS XR and VyOS sections, with the
//! synthetic answers of `rsim-ingest/tests/fixtures/ospf/`.

use std::sync::Arc;
use std::time::Duration;

use rsim_collect::fake::FakeTransport;
use rsim_collect::*;
use rsim_ingest::bgp::Outcome;
use rsim_ingest::ospf as reader;
use rsim_routing::ospf::Version;
use rsim_store::{Hash, SectionStatus, Snapshot, Store, change_hash};

use crate::keys;

const T0: u64 = 1_700_000_000_000;

fn fixture(vendor: &str, name: &str) -> String {
    let ext = if vendor.starts_with("ios") {
        "txt"
    } else {
        "json"
    };
    let p = format!(
        "{}/../rsim-ingest/tests/fixtures/ospf/{vendor}/{name}.{ext}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn device(vendor: Vendor) -> Device {
    Device {
        id: "r1".into(),
        vendor,
        address: "192.0.2.10".into(),
        credential: "lab".into(),
        site: None,
        capture_bgp: CaptureBgp::Off,
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    }
}

fn specs(vendor: Vendor) -> Vec<SectionSpec> {
    match vendor {
        Vendor::Nxos => rsim_collect::nxos::sections_with(false, CaptureBgp::Off),
        Vendor::Iosxe => rsim_collect::iosxe::sections_with(CaptureBgp::Off),
        #[cfg(feature = "iosxr")]
        Vendor::Iosxr => rsim_collect::iosxr::sections_with(CaptureBgp::Off),
        _ => rsim_collect::vyos::sections_with(CaptureBgp::Off),
    }
}

fn command(vendor: Vendor, section: &str) -> String {
    specs(vendor)
        .into_iter()
        .find(|s| s.name == section)
        .unwrap_or_else(|| panic!("no section {section}"))
        .command
}

/// The VyOS config with OSPFv2 in the main table and OSPFv3.
const VYOS_CONFIG: &str = r#"{"protocols":{"ospf":{"area":{"0":{}}},"ospfv3":{"area":{"0":{}}}}}"#;

/// The answer of each section: the OSPF fixtures and an empty answer of
/// each other section.
fn load(t: &FakeTransport, vendor: Vendor, name: &str) {
    for s in specs(vendor) {
        let answer = if rsim_collect::ospf::is_ospf(s.name) {
            continue;
        } else if s.name == "config" && vendor == Vendor::Vyos {
            VYOS_CONFIG.to_string()
        } else if matches!(s.name, "links" | "addresses" | "neighbours") {
            "[]".to_string()
        } else if s.format == rsim_store::Format::Json {
            "{}".to_string()
        } else {
            String::new()
        };
        t.reply("r1", &s.command, Ok(answer.into_bytes()));
    }
    for n in rsim_collect::ospf::V2
        .iter()
        .chain(rsim_collect::ospf::V3.iter())
    {
        set(t, vendor, n, &fixture(name, n));
    }
}

/// Sets the answer of an OSPF section. A VyOS OSPFv2 fixture holds the
/// answer of the default VRF, which the command of that VRF gives.
fn set(t: &FakeTransport, vendor: Vendor, section: &str, text: &str) {
    if vendor == Vendor::Vyos && rsim_collect::ospf::V2.contains(&section) {
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        let answer = v["default"]["answer"].to_string();
        let c = rsim_collect::ospf::frr_v2_command(section, "default").unwrap();
        t.reply("r1", &c, Ok(answer.into_bytes()));
    } else {
        t.reply(
            "r1",
            &command(vendor, section),
            Ok(text.as_bytes().to_vec()),
        );
    }
}

struct Env {
    _dir: tempfile::TempDir,
    t: Arc<FakeTransport>,
    c: Collector,
}

fn env(vendor: Vendor, name: &str) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(1)));
    load(&t, vendor, name);
    let store = Store::open(dir.path(), keys::keys()).unwrap();
    let source: Arc<dyn Source> = match vendor {
        Vendor::Nxos => Arc::new(rsim_collect::nxos::NxosSource::new(t.clone())),
        Vendor::Iosxe => Arc::new(rsim_collect::iosxe::IosxeSource::new(t.clone())),
        #[cfg(feature = "iosxr")]
        Vendor::Iosxr => Arc::new(rsim_collect::iosxr::IosxrSource::new(t.clone())),
        _ => Arc::new(rsim_collect::vyos::VyosSource::new(t.clone())),
    };
    let c = Collector::new(
        store,
        Box::new(vec![device(vendor)]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(source);
    Env { _dir: dir, t, c }
}

fn latest(e: &Env) -> Snapshot {
    e.c.store().latest().unwrap().unwrap()
}

fn status(e: &Env, section: &str) -> SectionStatus {
    latest(e).devices["r1"]
        .sections
        .iter()
        .find(|s| s.name == section)
        .unwrap()
        .status
        .clone()
}

fn read(e: &Env, vendor: &str) -> reader::DeviceOspf {
    let snap = latest(e);
    let inputs = reader::inputs(e.c.store(), &snap).unwrap();
    reader::read(vendor, &inputs["r1"])
}

/// The fixture of a section with each change of `pairs`.
fn swap(vendor: &str, section: &str, pairs: &[(&str, &str)]) -> String {
    let mut t = fixture(vendor, section);
    for (a, b) in pairs {
        assert!(t.contains(a), "{section}: {a}");
        t = t.replace(a, b);
    }
    t
}

#[tokio::test(start_paused = true)]
async fn ios_xe_publishes_instance_changes_and_suppresses_live_clock_ticks() {
    let mut e = env(Vendor::Iosxe, "iosxe");
    let first = e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let section = "ospf_lsdb_external";
    let ticks = swap("iosxe", section, &[(r#"LS age: 100"#, r#"LS age: 110"#)]);
    set(&e.t, Vendor::Iosxe, section, &ticks);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(e.c.run_cycle().await.unwrap().snapshot, None);
    assert_eq!(latest(&e).manifest.cycle, first);
    for n in rsim_collect::ospf::V2
        .iter()
        .chain(rsim_collect::ospf::V3.iter())
    {
        assert_eq!(status(&e, n), SectionStatus::Fresh, "{n}");
    }
    let d = read(&e, "iosxe");
    assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::Complete);
    assert_eq!(d.outcomes[&Version::V3].outcome, Outcome::Complete);
    assert_eq!(d.of(Version::V2, "default").next().unwrap().lsas.len(), 11);
    assert_eq!(d.of(Version::V3, "default").next().unwrap().lsas.len(), 21);

    let refresh = [
        ("LS age: 100", "LS age: 1799"),
        ("LS Seq Number: 80000001", "LS Seq Number: 80000002"),
        ("Checksum: 0x1A2B", "Checksum: 0x3C4D"),
    ];
    for n in rsim_collect::ospf::V2
        .iter()
        .chain(rsim_collect::ospf::V3.iter())
    {
        if n.contains("_lsdb_") {
            set(&e.t, Vendor::Iosxe, n, &swap("iosxe", n, &refresh));
        }
    }
    set(
        &e.t,
        Vendor::Iosxe,
        "ospf_neighbors",
        &swap("iosxe", "ospf_neighbors", &[("00:00:35", "00:00:31")]),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some(), "{r:?}");
    assert_ne!(latest(&e).manifest.cycle, first);

    let router = swap("iosxe", "ospf_lsdb_router", &refresh).replacen(
        "TOS 0 Metrics: 10",
        "TOS 0 Metrics: 30",
        1,
    );
    set(&e.t, Vendor::Iosxe, "ospf_lsdb_router", &router);
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some(), "a metric change is a change: {r:?}");
}

#[tokio::test(start_paused = true)]
async fn a_refused_command_fails_and_a_missing_feature_is_not_captured() {
    let mut e = env(Vendor::Iosxe, "iosxe");
    set(
        &e.t,
        Vendor::Iosxe,
        "ospf_lsdb_router",
        "% Permission denied\n",
    );
    for n in rsim_collect::ospf::V3 {
        e.t.reply(
            "r1",
            &command(Vendor::Iosxe, n),
            Ok(b"% Invalid input detected at '^' marker.\n".to_vec()),
        );
    }
    e.c.run_cycle().await.unwrap();
    assert!(!matches!(
        status(&e, "ospf_lsdb_router"),
        SectionStatus::Fresh
    ));
    assert!(matches!(
        status(&e, "ospfv3_lsdb_router"),
        SectionStatus::Absent { .. }
    ));
    let d = read(&e, "iosxe");
    assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::Failed);
    assert_eq!(d.outcomes[&Version::V3].outcome, Outcome::NotCaptured);
}

#[tokio::test(start_paused = true)]
async fn nx_os_publishes_sequence_numbers_and_suppresses_live_clock_ticks() {
    let mut e = env(Vendor::Nxos, "nxos");
    let first = e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let section = "ospf_lsdb_external";
    let ticks = swap("nxos", section, &[(r#""age": "100""#, r#""age": "110""#)]);
    set(&e.t, Vendor::Nxos, section, &ticks);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(e.c.run_cycle().await.unwrap().snapshot, None);
    assert_eq!(latest(&e).manifest.cycle, first);
    let d = read(&e, "nxos");
    assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::Complete);
    assert_eq!(d.outcomes[&Version::V3].outcome, Outcome::Complete);
    for n in rsim_collect::ospf::V2
        .iter()
        .chain(rsim_collect::ospf::V3.iter())
    {
        if n.contains("_lsdb_") {
            let t = swap(
                "nxos",
                n,
                &[
                    ("\"age\": \"100\"", "\"age\": \"1799\""),
                    ("\"seqno\": \"0x80000001\"", "\"seqno\": \"0x80000002\""),
                ],
            );
            set(&e.t, Vendor::Nxos, n, &t);
        }
    }
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some(), "{r:?}");
    assert_ne!(latest(&e).manifest.cycle, first);
}

#[tokio::test(start_paused = true)]
async fn vyos_combines_the_vrfs_of_the_config_and_reads_ospfv3() {
    let mut e = env(Vendor::Vyos, "vyos");
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let d = read(&e, "vyos");
    assert_eq!(
        d.outcomes[&Version::V2].outcome,
        Outcome::Complete,
        "{:?}",
        d.outcomes
    );
    assert_eq!(
        d.outcomes[&Version::V3].outcome,
        Outcome::Complete,
        "{:?}",
        d.outcomes
    );
    assert_eq!(d.of(Version::V2, "default").next().unwrap().lsas.len(), 11);
    assert_eq!(d.of(Version::V3, "default").next().unwrap().lsas.len(), 21);
}

#[tokio::test(start_paused = true)]
async fn vyos_publishes_instance_changes_and_suppresses_live_clock_ticks() {
    let mut e = env(Vendor::Vyos, "vyos");
    let first = e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let section = "ospf_lsdb_external";
    let ticks = swap("vyos", section, &[(r#""lsaAge": 100"#, r#""lsaAge": 110"#)]);
    set(&e.t, Vendor::Vyos, section, &ticks);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(e.c.run_cycle().await.unwrap().snapshot, None);
    assert_eq!(latest(&e).manifest.cycle, first);
    for (name, sequence, checksum) in [
        (
            "ospf_lsdb_external",
            (
                r#""lsaSeqNumber": "80000001""#,
                r#""lsaSeqNumber": "80000003""#,
            ),
            (r#""checksum": "1a2b""#, r#""checksum": "3d4e""#),
        ),
        (
            "ospfv3_lsdb_external",
            (
                r#""lsSequenceNumber": 2147483649"#,
                r#""lsSequenceNumber": 2147483651"#,
            ),
            (r#""checksum": 6699"#, r#""checksum": 7001"#),
        ),
    ] {
        for edits in [vec![sequence], vec![sequence, checksum]] {
            let changed = swap("vyos", name, &edits);
            set(&e.t, Vendor::Vyos, name, &changed);
            tokio::time::advance(Duration::from_secs(60)).await;
            assert!(
                e.c.run_cycle().await.unwrap().snapshot.is_some(),
                "{name} {edits:?}"
            );
            let digest = latest(&e).devices["r1"]
                .section(name)
                .unwrap()
                .blob
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(
                    &e.c.store().read_blob(&digest).unwrap()
                )
                .unwrap(),
                serde_json::from_str::<serde_json::Value>(&changed).unwrap(),
                "{name} {edits:?}"
            );
        }
    }
    for n in rsim_collect::ospf::V2 {
        if n.contains("_lsdb_") {
            let t = swap(
                "vyos",
                n,
                &[
                    ("\"lsaAge\": 100", "\"lsaAge\": 1799"),
                    (
                        "\"lsaSeqNumber\": \"80000001\"",
                        "\"lsaSeqNumber\": \"80000002\"",
                    ),
                    ("\"checksum\": \"1a2b\"", "\"checksum\": \"3c4d\""),
                ],
            );
            set(&e.t, Vendor::Vyos, n, &t);
        }
    }
    for n in rsim_collect::ospf::V3 {
        if n.contains("_lsdb_") {
            let t = swap(
                "vyos",
                n,
                &[
                    ("\"age\": 100", "\"age\": 1799"),
                    (
                        "\"lsSequenceNumber\": 2147483649",
                        "\"lsSequenceNumber\": 2147483650",
                    ),
                    ("\"checksum\": 6699", "\"checksum\": 7000"),
                ],
            );
            set(&e.t, Vendor::Vyos, n, &t);
        }
    }
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some(), "{r:?}");
    assert_ne!(latest(&e).manifest.cycle, first);
}

/// The change hash of a text as the answer of an OSPF section.
fn hash(specs: Vec<SectionSpec>, section: &str, text: &str) -> Hash {
    let s = specs
        .into_iter()
        .find(|s| s.name == section)
        .unwrap_or_else(|| panic!("no section {section}"));
    change_hash(&keys::keys(), s.format, text.as_bytes(), s.volatile).unwrap()
}

#[test]
fn ios_xe_process_elapsed_times_do_not_change_the_hash() {
    let text = |elapsed: &str, area: &str| {
        swap(
            "iosxe",
            "ospf",
            &[
                (
                    " Supports only single TOS(TOS0) routes\n",
                    &format!(
                        " Supports only single TOS(TOS0) routes\n Start time: 00:00:01.532, Time elapsed: {elapsed}\n"
                    ),
                ),
                ("It is a NSSA area", area),
            ],
        )
    };
    let h = |t: String| hash(rsim_collect::ospf::iosxe(), "ospf", &t);
    let first = h(text("00:00:22.332", "It is a NSSA area"));
    for elapsed in ["00:00:22", "5h12m", "1d02h", "1w6d", "1y2w"] {
        assert_eq!(h(text(elapsed, "It is a NSSA area")), first, "{elapsed}");
    }
    assert_ne!(h(text("1w6d", "It is a stub area")), first);
}

#[test]
fn ios_xr_ls_ack_list_lengths_do_not_change_the_hash() {
    let text = |current: u32, high: u32, cost: &str| {
        swap(
            "iosxr",
            "ospf_interfaces",
            &[
                (
                    "    Hello due in 00:00:03\nGigabitEthernet0/0/0/1",
                    &format!(
                        "    Hello due in 00:00:03\n  LS Ack List: current length {current}, high water mark {high}\nGigabitEthernet0/0/0/1"
                    ),
                ),
                ("POINT_TO_POINT, Cost: 10", cost),
            ],
        )
    };
    let h = |t: String| hash(rsim_collect::ospf::iosxr(), "ospf_interfaces", &t);
    let first = h(text(0, 4, "POINT_TO_POINT, Cost: 10"));
    assert_eq!(h(text(2, 11, "POINT_TO_POINT, Cost: 10")), first);
    assert_ne!(h(text(2, 11, "POINT_TO_POINT, Cost: 30")), first);
}

/// A VyOS OSPFv2 section with the answer of the VRF `RED` only, which FRR
/// nests under the VRF name, from the answer of the default VRF of the
/// fixture with each change of `pairs`.
fn red(section: &str, pairs: &[(&str, &str)]) -> String {
    let v: serde_json::Value = serde_json::from_str(&swap("vyos", section, pairs)).unwrap();
    serde_json::json!({ "RED": { "answer": { "RED": v["default"]["answer"] } } }).to_string()
}

#[test]
fn frr_timers_and_lsa_ages_of_a_named_vrf_do_not_change_the_hash() {
    let h = |section: &str, pairs: &[(&str, &str)]| {
        hash(rsim_collect::ospf::vyos(), section, &red(section, pairs))
    };
    let lsa = |age: &str, seq: &str, sum: &str, metric: &str| {
        h(
            "ospf_lsdb_router",
            &[
                ("\"lsaAge\": 100", age),
                ("\"lsaSeqNumber\": \"80000001\"", seq),
                ("\"checksum\": \"1a2b\"", sum),
                ("\"metric\": 10", metric),
            ],
        )
    };
    let first = lsa(
        "\"lsaAge\": 100",
        "\"lsaSeqNumber\": \"80000001\"",
        "\"checksum\": \"1a2b\"",
        "\"metric\": 10",
    );
    let refresh = |metric: &str| {
        lsa(
            "\"lsaAge\": 1799",
            "\"lsaSeqNumber\": \"80000002\"",
            "\"checksum\": \"3c4d\"",
            metric,
        )
    };
    assert_eq!(
        lsa(
            "\"lsaAge\": 1799",
            "\"lsaSeqNumber\": \"80000001\"",
            "\"checksum\": \"1a2b\"",
            "\"metric\": 10"
        ),
        first
    );
    assert_ne!(refresh("\"metric\": 10"), first);
    assert_ne!(refresh("\"metric\": 30"), first);

    let spf = |msecs: &str| {
        h(
            "ospf",
            &[(
                "\"routerId\": \"198.51.100.1\"",
                &format!("\"routerId\": \"198.51.100.1\", \"spfLastExecutedMsecs\": {msecs}"),
            )],
        )
    };
    assert_eq!(spf("100"), spf("4200"));

    let neighbor = |dead: &str, state: &str| {
        h(
            "ospf_neighbors",
            &[
                ("\"deadTimeMsecs\": 35000", dead),
                ("\"nbrState\": \"Full/-\"", state),
            ],
        )
    };
    let full = neighbor("\"deadTimeMsecs\": 35000", "\"nbrState\": \"Full/-\"");
    assert_eq!(
        neighbor("\"deadTimeMsecs\": 31000", "\"nbrState\": \"Full/-\""),
        full
    );
    assert_ne!(
        neighbor("\"deadTimeMsecs\": 31000", "\"nbrState\": \"Init/-\""),
        full
    );
}

#[tokio::test(start_paused = true)]
async fn ordinary_collection_publishes_external_expiry_and_recovery() {
    let mut e = env(Vendor::Iosxe, "iosxe");
    let section = "ospf_lsdb_external";
    for age in [100, 3600, 100] {
        let text = fixture("iosxe", section).replace("LS age: 100", &format!("LS age: {age}"));
        set(&e.t, Vendor::Iosxe, section, &text);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(
            e.c.run_cycle().await.unwrap().snapshot.is_some(),
            "age {age}"
        );
        let d = read(&e, "iosxe");
        let db = d.of(Version::V2, "default").next().unwrap();
        let routes = rsim_routing::ospf::compute(
            db,
            db.router_id.unwrap(),
            &rsim_routing::ospf::OspfProfile::of(rsim_routing::Platform::Iosxe),
        );
        let target = routes.route("203.0.113.64/26".parse().unwrap());
        assert_eq!(target.is_some(), age != 3600);
        if let Some(target) = target {
            assert_eq!(
                target
                    .next_hops
                    .iter()
                    .map(|h| h.gateway.to_string())
                    .collect::<Vec<_>>(),
                ["192.0.2.2"]
            );
        }
        assert_eq!(
            routes
                .route("203.0.113.0/26".parse().unwrap())
                .unwrap()
                .next_hops
                .iter()
                .map(|h| h.gateway.to_string())
                .collect::<Vec<_>>(),
            ["192.0.2.10"]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn checksum_change_replaces_the_winner_without_rewriting_the_other_sections() {
    use rsim_routing::{
        Platform,
        ospf::{OspfProfile, compute},
    };
    let mut e = env(Vendor::Iosxe, "iosxe");
    let section = "ospf_lsdb_external";
    let original = fixture("iosxe", section);
    let mut first = None;
    for (sum, expected_cost) in [("0001", 40), ("ffff", 50), ("0001", 40)] {
        let other = original
            .replace("0x1A2B", &format!("0x{sum}"))
            .replace("Metric: 20", "Metric: 30");
        set(
            &e.t,
            Vendor::Iosxe,
            section,
            &format!("{original}\n{other}"),
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        let snap = latest(&e);
        let control = snap.devices["r1"]
            .sections
            .iter()
            .find(|s| s.name == "ospf_lsdb_router")
            .unwrap();
        assert_eq!(*first.get_or_insert(control.blob), control.blob);
        let d = read(&e, "iosxe");
        let db = d.of(Version::V2, "default").next().unwrap();
        let routes = compute(db, db.router_id.unwrap(), &OspfProfile::of(Platform::Iosxe));
        let target = routes.route("203.0.113.64/26".parse().unwrap()).unwrap();
        assert_eq!(target.known_metric(), Some(expected_cost));
        assert_eq!(
            target
                .next_hops
                .iter()
                .map(|h| h.gateway.to_string())
                .collect::<Vec<_>>(),
            ["192.0.2.2"]
        );
        let ranges = target
            .spans
            .iter()
            .filter(|s| s.file.contains(section))
            .map(|s| (s.first_line, s.last_line))
            .collect::<Vec<_>>();
        assert_eq!(
            ranges,
            [if sum == "ffff" { (26, 39) } else { (6, 19) }],
            "{sum}"
        );
    }
}

mod service;

/// Include the classifier's header decision as well as the raw section hash.
fn published_identity(vendor: Vendor, section: &str, body: &str) -> Hash {
    let capture = Capture {
        device: device(vendor),
        collected_at: T0,
        sections: vec![RawSection {
            spec: specs(vendor)
                .into_iter()
                .find(|s| s.name == section)
                .unwrap(),
            result: Ok(body.as_bytes().to_vec()),
        }],
    };
    classify(&keys::keys(), &capture, None, false, &|_| None).sections[0]
        .change_hash
        .unwrap()
}

#[test]
fn the_age_comparison_is_local_to_a_process_vrf_and_area() {
    let section = "ospf_lsdb_external";
    let cisco = |process: &str, age: u32| {
        let first = fixture("iosxe", section);
        let other = first
            .replace("Process ID 1", &format!("Process ID {process}"))
            .replace("LS age: 100", &format!("LS age: {age}"));
        published_identity(Vendor::Iosxe, section, &format!("{first}\n{other}"))
    };
    for scope in ["2", "1, VRF RED"] {
        assert_eq!(cisco(scope, 100), cisco(scope, 1001));
        assert_ne!(cisco(scope, 100), cisco(scope, 3600));
    }
    assert_eq!(cisco("1", 999), cisco("1", 1000));
    assert_ne!(cisco("1", 1000), cisco("1", 1001));
    assert_eq!(cisco("1", 1001), cisco("1", 1150));

    let nx = |area: &str, age: u32| {
        let row = |area: &str, age: u32| {
            serde_json::json!({"aid":area, "TABLE_lsdb":{"ROW_lsdb":[{
                "advrouter":"198.51.100.2", "age":age, "lsid":"198.51.100.2",
                "seqno":"0x80000001", "checksum":"0x1a2b"
            }]}})
        };
        let body = serde_json::json!({"TABLE_ctx":{"ROW_ctx":[{
            "cname":"default", "ptag":"1", "TABLE_area":{"ROW_area":[row("0",100),row(area,age)]}
        }]}});
        published_identity(Vendor::Nxos, "ospf_lsdb_router", &body.to_string())
    };
    assert_eq!(nx("0.0.0.1", 100), nx("0.0.0.1", 1001));
    assert_ne!(nx("0.0.0.0", 1000), nx("0.0.0.0", 1001));
    assert_ne!(nx("0.0.0.1", 100), nx("0.0.0.1", 3600));
}

#[tokio::test(start_paused = true)]
async fn the_named_frr_database_keeps_its_root_and_withdraws_only_its_own_external() {
    use rsim_routing::{
        Platform,
        ospf::{OspfProfile, compute},
    };
    let mut e = env(Vendor::Vyos, "vyos");
    let mut config: serde_json::Value = serde_json::from_str(VYOS_CONFIG).unwrap();
    config["vrf"] = serde_json::json!({"name":{"RED":{"protocols":{"ospf":{"area":{"0":{}}}}}}});
    set(&e.t, Vendor::Vyos, "config", &config.to_string());
    let command = |name| rsim_collect::ospf::frr_v2_command(name, "RED").unwrap();
    for section in rsim_collect::ospf::V2 {
        let value: serde_json::Value = serde_json::from_str(&fixture("vyos", section)).unwrap();
        let body = serde_json::json!({"RED":value["default"]["answer"]});
        e.t.reply("r1", &command(section), Ok(body.to_string().into_bytes()));
    }
    let section = "ospf_lsdb_external";
    let external: serde_json::Value = serde_json::from_str(&fixture("vyos", section)).unwrap();
    for (age, publish) in [(100, true), (1200, false), (3600, true), (100, true)] {
        let mut answer = external["default"]["answer"].clone();
        answer["asExternalLinkStates"][0]["lsaAge"] = age.into();
        answer["asExternalLinkStates"][0]["metricType"] = "E2".into();
        e.t.clear_log();
        let body = serde_json::json!({"RED":answer});
        e.t.reply("r1", &command(section), Ok(body.to_string().into_bytes()));
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(
            e.c.run_cycle().await.unwrap().snapshot.is_some(),
            publish,
            "age {age}"
        );
        for name in rsim_collect::ospf::V2 {
            assert!(
                e.t.log().contains(&("r1".to_string(), command(name))),
                "{name}"
            );
        }
        let d = read(&e, "vyos");
        assert_eq!(d.outcomes[&Version::V2].outcome, Outcome::Complete);
        for (vrf, expected_cost) in [("default", Some(40)), ("RED", (age != 3600).then_some(20))] {
            let db = d.of(Version::V2, vrf).next().unwrap();
            assert_eq!(db.router_id.unwrap().to_string(), "198.51.100.1");
            assert_eq!(db.interfaces.len(), 2);
            assert_eq!(db.neighbors.len(), 2);
            let result = compute(
                db,
                db.router_id.unwrap(),
                &OspfProfile::of(Platform::FrrTraditional),
            );
            let ext = result.route("203.0.113.64/26".parse().unwrap());
            assert_eq!(
                ext.map(|r| r.known_metric()),
                expected_cost.map(Some),
                "{vrf} {age}"
            );
            if let Some(route) = ext {
                assert_eq!(route.next_hops[0].gateway.to_string(), "192.0.2.2");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn frr_reads_a_named_ipv6_process_independently_of_the_default_and_ipv4() {
    use rsim_routing::{
        Platform,
        ospf::{OspfProfile, compute},
    };
    let mut e = env(Vendor::Vyos, "vyos");
    let command_for =
        |name| command(Vendor::Vyos, name).replace("show ipv6 ospf6 ", "show ipv6 ospf6 vrf RED ");
    assert_eq!(
        command_for("ospfv3_lsdb_external"),
        r#"PATH=/usr/sbin:/sbin:/usr/bin:/bin vtysh -c "show ipv6 ospf6 vrf RED database as-external detail json""#
    );
    for name in rsim_collect::ospf::V3 {
        let text = fixture("vyos", name)
            .replace("eth0", "eth20")
            .replace("eth1", "eth21");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        e.t.reply(
            "r1",
            &command_for(name),
            Ok(serde_json::json!({"RED":body}).to_string().into_bytes()),
        );
    }
    for (with_default, age, published) in [
        (false, 100, true),
        (false, 200, false),
        (true, 100, true),
        (true, 300, false),
        (true, 3600, true),
        (true, 100, true),
        (false, 100, true),
    ] {
        e.t.clear_log();
        let mut config =
            serde_json::json!({"vrf":{"name":{"RED":{"protocols":{"ospfv3":{"area":{"0":{}}}}}}}});
        if with_default {
            config["protocols"] = serde_json::json!({"ospfv3":{"area":{"0":{}}}});
        }
        set(&e.t, Vendor::Vyos, "config", &config.to_string());
        let name = "ospfv3_lsdb_external";
        let mut ext: serde_json::Value = serde_json::from_str(&fixture("vyos", name)).unwrap();
        ext["asScopedLinkStateDb"][0]["lsa"][0]["age"] = age.into();
        ext["asScopedLinkStateDb"][0]["lsa"][0]["bits"] = "E--".into();
        // FRR 9.1 emits the direct answer for the requested VRF.
        // Also exercise a wrapper inside the per-command envelope.
        let answer = if with_default {
            serde_json::json!({"RED":ext})
        } else {
            ext
        };
        e.t.reply(
            "r1",
            &command_for(name),
            Ok(answer.to_string().into_bytes()),
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(
            e.c.run_cycle().await.unwrap().snapshot.is_some(),
            published,
            "default {with_default} age {age}"
        );
        let commands = e.t.log();
        for section in rsim_collect::ospf::V3 {
            assert!(
                commands.contains(&("r1".into(), command_for(section))),
                "{section}"
            );
            assert_eq!(
                commands.contains(&("r1".into(), command(Vendor::Vyos, section))),
                with_default,
                "{section}"
            );
        }
        assert!(
            !commands
                .iter()
                .any(|(_, cmd)| cmd.contains("show ip ospf "))
        );
        let observed = read(&e, "vyos");
        assert_eq!(observed.outcomes[&Version::V3].outcome, Outcome::Complete);
        assert_eq!(observed.of(Version::V2, "RED").count(), 0);
        assert_eq!(
            observed.of(Version::V3, "default").count(),
            usize::from(with_default)
        );
        for scope in ["RED", "default"] {
            if scope == "default" && !with_default {
                continue;
            }
            let db = observed.of(Version::V3, scope).next().unwrap();
            assert_eq!(db.neighbors.len(), 2);
            assert!(
                db.interfaces
                    .iter()
                    .any(|i| i.name == if scope == "RED" { "eth20" } else { "eth0" })
            );
            let calc = compute(
                db,
                db.router_id.unwrap(),
                &OspfProfile::of(Platform::FrrTraditional),
            );
            let route = calc.route("2001:db8:98::/64".parse().unwrap());
            let expected = if scope == "default" {
                Some(40)
            } else {
                (age != 3600).then_some(20)
            };
            assert_eq!(
                route.map(|r| r.known_metric()),
                expected.map(Some),
                "{scope} {age}"
            );
            if let Some(r) = route {
                assert_eq!(r.next_hops[0].gateway.to_string(), "fe80::2");
            }
        }
    }
}

#[cfg(feature = "iosxr")]
#[tokio::test(start_paused = true)]
async fn xr_separates_reused_process_ids_in_named_and_default_command_replies() {
    use rsim_routing::{
        Platform,
        ospf::{OspfProfile, compute},
    };
    let mut e = env(Vendor::Iosxr, "iosxr");
    let config = "router ospf 1\n area 0\n !\n vrf BLUE\n  area 0\n !\n!\nrouter ospfv3 1\n area 0\n !\n vrf RED\n  area 0\n !\n!\nrouter bgp 65001\n vrf OTHER\n!\n";
    set(&e.t, Vendor::Iosxr, "config", config);
    let mut plan = vec![];
    for (sections, proto, scope) in [
        (rsim_collect::ospf::V2.as_slice(), "show ospf", "BLUE"),
        (rsim_collect::ospf::V3.as_slice(), "show ospfv3", "RED"),
    ] {
        for &name in sections {
            let cmd =
                command(Vendor::Iosxr, name).replacen(proto, &format!("{proto} vrf {scope}"), 1);
            let text =
                fixture("iosxr", name).replace("GigabitEthernet0/0/0/", "GigabitEthernet0/1/0/");
            e.t.reply("r1", &cmd, Ok(text.into_bytes()));
            plan.push(("r1".to_owned(), cmd));
        }
    }
    for cmd in [
        "show ospf vrf BLUE database router",
        "show ospf vrf BLUE database external",
        "show ospfv3 vrf RED database inter-area prefix",
        "show ospfv3 vrf RED database inter-area router",
        "show ospfv3 vrf RED database external",
    ] {
        assert!(plan.contains(&("r1".into(), cmd.into())), "{cmd}");
    }
    for (age, denied, publish) in [
        (100, false, true),
        (200, false, false),
        (3600, false, true),
        (100, false, true),
        (100, true, true),
        (100, false, true),
    ] {
        e.t.clear_log();
        let reply = if denied {
            "% Permission denied".to_string()
        } else {
            swap(
                "iosxr",
                "ospfv3_lsdb_external",
                &[
                    ("LS age: 100", &format!("LS age: {age}")),
                    (
                        "Metric Type: 1 (Comparable directly to link state metric)",
                        "Metric Type: 2",
                    ),
                ],
            )
        };
        e.t.reply(
            "r1",
            "show ospfv3 vrf RED database external",
            Ok(reply.into_bytes()),
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(
            e.c.run_cycle().await.unwrap().snapshot.is_some(),
            publish,
            "age {age} denied {denied}"
        );
        let mut cmds =
            e.t.log()
                .into_iter()
                .filter(|(_, cmd)| cmd.starts_with("show ospf") && cmd.contains(" vrf "))
                .collect::<Vec<_>>();
        cmds.sort();
        plan.sort();
        assert_eq!(cmds, plan);
        let observed = read(&e, "iosxr");
        let ipv6 = &observed.outcomes[&Version::V3];
        assert_eq!(
            ipv6.outcome,
            if denied {
                Outcome::Partial
            } else {
                Outcome::Complete
            }
        );
        if denied {
            assert!(
                ipv6.detail
                    .as_deref()
                    .unwrap()
                    .contains("ospfv3_lsdb_external VRF RED failed")
            );
        }
        assert_eq!(observed.outcomes[&Version::V2].outcome, Outcome::Complete);
        assert_eq!(observed.of(Version::V2, "BLUE").count(), 1);
        assert_eq!(observed.of(Version::V2, "RED").count(), 0);
        assert_eq!(observed.of(Version::V3, "BLUE").count(), 0);
        for scope in ["RED", "default"] {
            let red = scope == "RED";
            let db = observed.of(Version::V3, scope).next().unwrap();
            assert_eq!(db.neighbors.len(), 2);
            let gig = &db.interfaces[0];
            assert_eq!(
                gig.name,
                if red {
                    "GigabitEthernet0/1/0/0"
                } else {
                    "GigabitEthernet0/0/0/0"
                }
            );
            let expected = 3 + if red {
                1 + fixture("iosxr", "ospfv3_interfaces").lines().count() as u32
            } else {
                0
            };
            assert_eq!(gig.span.first_line, expected);
            let calc = compute(db, db.router_id.unwrap(), &OspfProfile::of(Platform::Iosxr));
            let ext = calc.route("2001:db8:98::/64".parse().unwrap());
            let metric = if red {
                (!denied && age < 3600).then_some(20)
            } else {
                Some(40)
            };
            assert_eq!(ext.map(|r| r.known_metric()), metric.map(Some));
            let routes = reader::routes::OspfRoutes::of(Some(&observed), scope, Platform::Iosxr);
            let costs: Vec<_> = routes
                .metrics()
                .into_iter()
                .filter(|(prefix, _)| *prefix == "2001:db8:98::/64".parse().unwrap())
                .map(|(_, m)| m.unwrap())
                .collect();
            assert_eq!(costs, metric.into_iter().collect::<Vec<_>>(), "{scope}");
            if let Some(route) = ext {
                assert_eq!(route.next_hops[0].gateway.to_string(), "fe80::2");
            }
        }
    }
}

mod retained;
