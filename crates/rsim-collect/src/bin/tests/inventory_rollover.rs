//! Run the repeated collector against a private SQL schema. The transport
//! answers one synthetic read per device so the log identifies every job.

use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use rsim_collect::fake::FakeTransport;
use rsim_collect::{BoxFuture, RawSection, SectionSpec, Ssh, Timeouts};
use rsim_inventory::{Change, CollectionMode, Origin, env::import, import_changes};
use rsim_store::{Class, Format, Snapshot};

const DEMO: &str = include_str!("../../../../../demos/enterprise/devices.txt");
const START: u64 = 1_795_420_800_000;
const TENANT: &str = "vco-lab-ent-a";
const ACCOUNT: &str = "equinix-lab";
const SECRET: &str = "unused-test-value";

fn routers() -> impl Iterator<Item = [&'static str; 4]> {
    DEMO.lines().filter(|l| !l.is_empty()).map(|line| {
        line.split_whitespace()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    })
}

fn settings(timeout: u32) -> BTreeMap<String, String> {
    let mut env = parse_env(&format!(
        "VYOS_EDGE_IP=192.0.2.1\nVYOS_EDGE_TIMEOUT={timeout}\n\
        UNIFI_CONTROLLER=192.0.2.2\nUNIFI_SITES=default,branch\nUNIFI_API_KEY={SECRET}\n\
        VELOCLOUD_LAB_URL=https://192.0.2.3\nVELOCLOUD_LAB_ENTERPRISES=ent-a,ent-b\n\
        VELOCLOUD_LAB_TOKEN={SECRET}\nVELOCLOUD_LAB_RELEASE=6.4.0\n\
        PVE_LAB_URL=https://192.0.2.4:8006\nPVE_LAB_TOKEN=reader@pve!collect={SECRET}\n\
        EQUINIX_LAB_URL=https://192.0.2.5\nEQUINIX_CLIENT_ID=review\nEQUINIX_CLIENT_SECRET={SECRET}\n"
    ));
    for p in ["NXOS", "IOSXE", "IOSXR", "VYOS"] {
        env.insert(format!("{p}_USER"), "reader".into());
        env.insert(format!("{p}_PASS"), SECRET.into());
    }
    for [name, vendor, address, mode] in routers() {
        let key = format!("{vendor}_{name}")
            .replace('-', "_")
            .to_ascii_uppercase();
        env.insert(format!("{key}_IP"), address.into());
        env.insert(format!("{key}_CAPTURE_BGP"), mode.into());
    }
    env
}

fn verify_inventory(inv: &Inventory, timeout: u32) -> Vec<String> {
    assert_eq!(inv.groups.len(), 8);
    assert!(!serde_json::to_string(inv).unwrap().contains(SECRET));
    let resolved = inv.resolve().unwrap();
    let rows: BTreeMap<_, _> = resolved.iter().map(|d| (d.name.as_str(), d)).collect();
    assert_eq!(rows.len(), 47);
    assert_eq!(routers().count(), 40);
    for [name, vendor, address, mode] in routers() {
        let d = rows[name];
        assert_eq!(d.address, address);
        assert_eq!(d.vendor, vendor);
        assert_eq!(d.settings.capture_bgp.value.word(), mode);
        assert_eq!(d.settings.capture_bgp.origin, Origin::Device);
        assert_eq!(d.settings.credential.value.as_deref(), Some(vendor));
        assert_eq!(d.settings.credential.origin, Origin::Group);
        assert_eq!(d.settings.timeout_seconds.value, 45);
    }
    for (name, vendor, address, site) in [
        ("edge", "vyos", "192.0.2.1", None),
        ("unifi-default", "unifi", "192.0.2.2", Some("default")),
        ("unifi-branch", "unifi", "192.0.2.2", Some("branch")),
        (TENANT, "velocloud", "https://192.0.2.3", Some("ent-a")),
        (
            "vco-lab-ent-b",
            "velocloud",
            "https://192.0.2.3",
            Some("ent-b"),
        ),
        ("pve-lab", "pve", "https://192.0.2.4:8006", None),
        (ACCOUNT, "equinix", "https://192.0.2.5", None),
    ] {
        let d = rows[name];
        assert_eq!(d.vendor, vendor);
        assert_eq!(d.address, address);
        assert_eq!(d.console_site.as_deref(), site);
    }
    assert_eq!(rows["edge"].settings.timeout_seconds.value, timeout);
    assert_eq!(rows["edge"].settings.timeout_seconds.origin, Origin::Device);
    assert_eq!(
        rows[TENANT].settings.orchestrator_release.value.as_deref(),
        Some("6.4.0")
    );
    rows.keys().map(|id| id.to_string()).collect()
}

struct CycleClock(AtomicU64);
impl Clock for CycleClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

struct Read {
    vendor: Vendor,
    transport: Arc<FakeTransport>,
    timeout: u32,
}

fn request(d: &Device) -> SectionSpec {
    let site = d.site.as_deref().unwrap_or_default();
    match d.vendor {
        Vendor::Velocloud => velocloud::sections(velocloud::DEFAULT_BASE, site)
            .into_iter()
            .find(|s| s.name == "edges_v2")
            .unwrap(),
        Vendor::Unifi => rsim_collect::unifi::sections(site)
            .into_iter()
            .find(|s| s.name == "networks")
            .unwrap(),
        _ => SectionSpec {
            name: "config",
            command: if d.vendor.ssh() {
                format!("show {}", d.capture_bgp.name())
            } else {
                format!("/mock/{}", d.vendor)
            },
            class: Class::Configuration,
            format: Format::Text,
            volatile: &[],
            extracts: &[],
            keep: &[],
            optional: false,
        },
    }
}

impl Source for Read {
    fn vendor(&self) -> Vendor {
        self.vendor
    }

    fn sections(&self, d: &Device) -> Vec<SectionSpec> {
        vec![request(d)]
    }

    fn fetch<'a>(&'a self, d: &'a Device, times: Timeouts) -> BoxFuture<'a, Vec<RawSection>> {
        // Time is paused within each cycle. Observe the actual request deadline
        // synchronously, before any task can advance the virtual clock.
        let seconds = match d.id.as_str() {
            "edge" => self.timeout,
            ACCOUNT => 900,
            _ => 45,
        };
        assert_eq!(
            times.deadline,
            Some(tokio::time::Instant::now() + Duration::from_secs(seconds.into())),
            "{}",
            d.id
        );
        Box::pin(async move {
            let spec = self.sections(d).pop().unwrap();
            let result = if d.vendor.ssh() {
                self.transport.run(d, &spec.command).await
            } else {
                self.transport.get(d, &spec.command).await
            };
            vec![RawSection { spec, result }]
        })
    }
}

fn mock(
    mut collector: Collector,
    devices: &[Device],
    t: &Arc<FakeTransport>,
    timeout: u32,
) -> Collector {
    for d in devices {
        let payload = match d.vendor {
            Vendor::Velocloud | Vendor::Unifi => serde_json::json!([{"name":d.site}]).to_string(),
            _ => format!("hostname {}\n", d.id),
        };
        t.reply(&d.id, &request(d).command, Ok(payload.into_bytes()));
    }
    for vendor in Vendor::ALL {
        collector = collector.with_source(Arc::new(Read {
            vendor,
            transport: t.clone(),
            timeout,
        }));
    }
    collector
}

async fn cycle(
    c: &mut Collector,
    clock: &CycleClock,
    second: u64,
    t: &FakeTransport,
    expected: &[String],
) -> CycleReport {
    clock.0.store(START + second * 1000, Ordering::Relaxed);
    let at = t.log().len();
    tokio::time::pause();
    let report = c.run_cycle().await.unwrap();
    tokio::time::resume();
    assert!(report.failed.is_empty(), "{report:?}");
    assert!(report.extract_errors.is_empty(), "{report:?}");
    assert_eq!(report.due, expected.len());
    assert_eq!(report.collected, expected);
    let mut reads: Vec<_> = t.log().into_iter().skip(at).map(|(id, _)| id).collect();
    reads.sort();
    assert_eq!(reads, expected);
    report
}

fn check_snapshot(s: &Snapshot, version: u64) {
    assert_eq!(s.manifest.inventory_version, Some(version));
    assert_eq!(s.devices.len(), 47);
    for [name, vendor, address, mode] in routers() {
        let d = &s.devices[name];
        assert_eq!(d.vendor, vendor);
        assert_eq!(d.management_address.as_deref(), Some(address));
        assert_eq!(d.capture_bgp.unwrap().name(), mode);
    }
    assert_eq!(
        s.devices[TENANT].section("edges_v2").unwrap().command,
        "GET /api/sdwan/v2/enterprises/ent-a/edges"
    );
    assert_eq!(
        s.devices["vco-lab-ent-b"]
            .section("edges_v2")
            .unwrap()
            .command,
        "GET /api/sdwan/v2/enterprises/ent-b/edges"
    );
}

#[tokio::test]
async fn scheduled_collection_reloads_only_the_changed_inventory_scope() {
    let Some(db) = rsim_inventory::test_database("collect_inventory_rollover").await else {
        return;
    };
    assert!(db.migrate().await.unwrap().is_empty());
    let env = settings(75);
    db.apply("tester", &import_changes(import(&env).unwrap()))
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Keys::new([1; 32], [2; 32])).unwrap();
    let clock = Arc::new(CycleClock(AtomicU64::new(START)));
    let mut c = Collector::new(
        store,
        Box::new(Vec::<Device>::new()),
        Schedule {
            spread: false,
            slack: Duration::ZERO,
            ..Schedule::default()
        },
        Limits::default(),
        clock.clone(),
    )
    .unwrap();
    let mut revisions = BTreeMap::new();
    let trust = Arc::new(TrustStore::memory(PinPolicy::Strict));
    let memory = Arc::new(VelocloudMemory::new());
    let local = LocalSettings {
        env: &env,
        key: None,
        edge_arp: &[],
    };
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let (base, devices) =
        configure_from_inventory(&db, &local, &trust, &memory, &mut c, &mut revisions)
            .await
            .unwrap();
    let all = verify_inventory(&base, 75);
    c = mock(c, &devices, &t, 75);
    let first = cycle(&mut c, &clock, 0, &t, &all).await.snapshot.unwrap();
    let (pin, old) = c.store().pinned_snapshot(Some(first)).unwrap().unwrap();
    check_snapshot(&old, base.version);

    let Err(error) = import(&settings(0)) else {
        panic!("zero timeout was accepted")
    };
    assert!(error.contains("VYOS_EDGE_TIMEOUT"));
    assert!(!error.contains(SECRET));
    assert_eq!(db.load().await.unwrap(), base);
    db.apply("tester", &import_changes(import(&settings(90)).unwrap()))
        .await
        .unwrap();
    assert_eq!(db.version().await.unwrap(), base.version + 1);
    let (edited, devices) =
        configure_from_inventory(&db, &local, &trust, &memory, &mut c, &mut revisions)
            .await
            .unwrap();
    assert_eq!(verify_inventory(&edited, 90), all);
    let before = base.resolve().unwrap();
    let after = edited.resolve().unwrap();
    let changed: Vec<_> = before
        .iter()
        .zip(&after)
        .filter(|(a, b)| a != b)
        .map(|(a, _)| a.name.as_str())
        .collect();
    assert_eq!(changed, ["edge"]);
    c = mock(c, &devices, &t, 90);
    let idle = cycle(&mut c, &clock, 1, &t, &[]).await;
    let published = c.store().snapshot(idle.snapshot.unwrap()).unwrap();
    check_snapshot(&published, edited.version);
    assert_eq!(published.devices, old.devices);

    let minute: Vec<_> = all
        .iter()
        .filter(|id| id.as_str() != ACCOUNT)
        .cloned()
        .collect();
    assert_eq!(minute.len(), 46);
    cycle(&mut c, &clock, 60, &t, &minute).await;
    let mut tenant = edited
        .devices
        .iter()
        .find(|d| d.name == TENANT)
        .unwrap()
        .clone();
    tenant.settings.collection = Some(CollectionMode::Manual);
    db.apply("tester", &[Change::PutDevice(tenant)])
        .await
        .unwrap();
    let (manual, devices) =
        configure_from_inventory(&db, &local, &trust, &memory, &mut c, &mut revisions)
            .await
            .unwrap();
    c = mock(c, &devices, &t, 90);
    let auto: Vec<_> = minute
        .iter()
        .filter(|id| id.as_str() != TENANT)
        .cloned()
        .collect();
    let due = cycle(&mut c, &clock, 120, &t, &auto).await;
    check_snapshot(
        &c.store().snapshot(due.snapshot.unwrap()).unwrap(),
        manual.version,
    );
    db.request_collection("tester", &[TENANT.into()])
        .await
        .unwrap();
    c.request(db.take_collection_requests().await.unwrap());
    cycle(&mut c, &clock, 121, &t, &[TENANT.into()]).await;
    assert!(db.take_collection_requests().await.unwrap().is_empty());
    cycle(&mut c, &clock, 122, &t, &[]).await;
    db.apply("tester", &import_changes(import(&env).unwrap()))
        .await
        .unwrap();
    let (restored, devices) =
        configure_from_inventory(&db, &local, &trust, &memory, &mut c, &mut revisions)
            .await
            .unwrap();
    assert_eq!(restored.resolve().unwrap(), before);
    c = mock(c, &devices, &t, 75);
    let restored_read = cycle(&mut c, &clock, 181, &t, &minute).await;
    check_snapshot(
        &c.store().snapshot(restored_read.snapshot.unwrap()).unwrap(),
        restored.version,
    );
    assert_eq!(pin.snapshot(first).unwrap(), old);
    assert_eq!(c.store().snapshot(first).unwrap(), old);
    assert!(db.migrate().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_manual_tenant_cannot_inherit_another_tenants_capture_after_restart() {
    let Some(db) = rsim_inventory::test_database("collect_inventory_scope").await else {
        return;
    };
    let env = parse_env(
        "VELOCLOUD_LAB_URL=https://192.0.2.3\n\
        VELOCLOUD_LAB_ENTERPRISES=ent-a,ent-b\nVELOCLOUD_LAB_TOKEN=unused-test-value\n\
        VELOCLOUD_LAB_RELEASE=6.4.0\n",
    );
    db.apply("tester", &import_changes(import(&env).unwrap()))
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(CycleClock(AtomicU64::new(START)));
    let local = LocalSettings {
        env: &env,
        key: None,
        edge_arp: &[],
    };
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    let other = "vco-lab-ent-b";
    let mut previous = None;
    // Open a new writer and lose every in-memory scheduler entry each time.
    // The operator keeps both devices manual across the selector edits.
    for (i, site) in ["ent-a", "ent-a", "ent-c", "ent-c", "ent-a"]
        .into_iter()
        .enumerate()
    {
        if i > 0 {
            let mut rows = db.load().await.unwrap().devices;
            for d in &mut rows {
                d.settings.collection = Some(CollectionMode::Manual);
                if d.name == TENANT {
                    d.console_site = Some(site.into());
                }
            }
            if i != 3 {
                db.apply(
                    "tester",
                    &rows.into_iter().map(Change::PutDevice).collect::<Vec<_>>(),
                )
                .await
                .unwrap();
            }
        }
        let store = Store::open(dir.path(), Keys::new([1; 32], [2; 32])).unwrap();
        let mut c = Collector::new(
            store,
            Box::new(Vec::<Device>::new()),
            Schedule::default(),
            Limits::default(),
            clock.clone(),
        )
        .unwrap();
        let (inv, devices) = configure_from_inventory(
            &db,
            &local,
            &Arc::new(TrustStore::memory(PinPolicy::Strict)),
            &Arc::new(VelocloudMemory::new()),
            &mut c,
            &mut BTreeMap::new(),
        )
        .await
        .unwrap();
        c = mock(c, &devices, &t, 75);
        let at = i as u64 * 10;
        if i == 0 {
            cycle(&mut c, &clock, at, &t, &[TENANT.into(), other.into()]).await;
            let (pin, first) = c.store().pinned_snapshot(None).unwrap().unwrap();
            assert_eq!(first.devices[TENANT].console_site.as_deref(), Some(site));
            previous = Some((pin, first));
            continue;
        }
        let (pin, first) = previous.as_ref().unwrap();
        let idle = cycle(&mut c, &clock, at, &t, &[]).await;
        let before = c.store().latest().unwrap().unwrap();
        assert_eq!(before.manifest.inventory_version, Some(inv.version));
        assert_eq!(before.devices[other], first.devices[other]);
        if i == 2 || i == 4 {
            assert_eq!(idle.removed, [TENANT]);
            assert!(!before.devices.contains_key(TENANT));
            db.request_collection("tester", &[TENANT.into()])
                .await
                .unwrap();
            c.request(db.take_collection_requests().await.unwrap());
            cycle(&mut c, &clock, at + 1, &t, &[TENANT.into()]).await;
        } else {
            assert!(idle.removed.is_empty());
            assert_eq!(before.devices[TENANT].console_site.as_deref(), Some(site));
            if i == 1 {
                assert_eq!(before.devices[TENANT], first.devices[TENANT]);
            }
            if i == 3 {
                assert!(idle.snapshot.is_none());
            }
        }
        let latest = c.store().latest().unwrap().unwrap();
        let current = &latest.devices[TENANT];
        assert_eq!(current.console_site.as_deref(), Some(site));
        let section = current.section("edges_v2").unwrap();
        assert_eq!(
            section.command,
            format!("GET /api/sdwan/v2/enterprises/{site}/edges")
        );
        let body = c.store().read_blob(&section.blob.unwrap()).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!([{"name":site}])
        );
        assert_eq!(latest.devices[other], first.devices[other]);
        assert_eq!(&pin.snapshot(first.manifest.cycle).unwrap(), first);
    }
}
