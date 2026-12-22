//! The site import of an Infrahub device: the setting `import_sites`, the
//! sites of a 6-level tree and a 3-level tree, the placement of the matched
//! devices in one inventory version, a device with a manual site, a match
//! that is not unique, and an import on request. The SQL tests need
//! `RSIM_TEST_DATABASE_URL`; with it unset they print that they are skipped
//! and pass.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsim_collect::infrahub;
use rsim_collect::infrahub_sync::{self, Summary};
use rsim_collect::{
    BoxFuture, Collector, CycleReport, DEFAULT_INTERVAL, Device, Limits, RawSection, Schedule,
    SectionSpec, Source, Timeouts, TokioClock, Vendor,
};
use rsim_inventory::{
    Change, Db, Group, ImportSites, SITE_SOURCE_MANUAL, Settings, Site, infrahub_site_source,
    test_database,
};
use rsim_store::{Keys, Store};
use serde_json::{Value, json};

/// The Infrahub device of the tests.
const IH: &str = "infrahub-main";

fn loc(id: &str, role: &str, name: &str, shortname: &str, parent: Option<&str>) -> Value {
    json!({"id": id, "role": role, "name": name, "shortname": shortname, "parent_id": parent})
}

/// A 6-level tree with the site `ktw-1` and a 3-level tree with the site
/// `fra-1`.
fn locations() -> Value {
    let mut poland = loc("c-pl", "country", "Poland", "pl", Some("r-emea"));
    poland["timezone"] = json!("Europe/Warsaw");
    json!([
        loc("r-emea", "region", "EMEA", "emea", None),
        poland,
        loc("m-ktw", "metro", "Katowice", "ktw", Some("c-pl")),
        loc("f-ktw1", "site", "KTW-1", "ktw-1", Some("m-ktw")),
        loc("s-1", "room", "KTW-1-Suite-1", "ktw-1-s-1", Some("f-ktw1")),
        loc(
            "rk-1",
            "rack",
            "KTW-1-SUITE-1-R1-1",
            "ktw-1-s-1-r-1-1",
            Some("s-1")
        ),
        loc("l-de", "country", "Germany", "de", None),
        loc("l-fra1", "site", "FRA-1", "fra-1", Some("l-de")),
        loc("l-r1", "rack", "R1", "fra-1-r1", Some("l-fra1")),
    ])
}

/// An active device of the section `devices` with more fields.
fn node(id: &str, name: &str, fields: Value) -> Value {
    let mut v = json!({"id": id, "name": name, "status": "active", "is_provider_port": false});
    for (k, x) in fields.as_object().unwrap() {
        v[k.as_str()] = x.clone();
    }
    v
}

fn devices() -> Value {
    json!([
        node(
            "d-leaf1",
            "leaf-01",
            json!({"serial": "FDO0001", "primary_address": "192.0.2.11/32", "rack_id": "rk-1"})
        ),
        node("v-fw1", "fw-01", json!({"hosting_device_id": "d-leaf1"})),
        node(
            "dev-a",
            "edge-a",
            json!({"serial": "SN-A", "rack_id": "l-r1"})
        ),
        node(
            "dev-b",
            "edge-b",
            json!({"serial": "SN-B", "rack_id": "l-r1"})
        ),
        node(
            "d-old",
            "old-01",
            json!({"status": "decommissioned", "rack_id": "rk-1"})
        ),
        node(
            "pc-1",
            "provider-1",
            json!({"is_provider_port": true, "deployment_location_id": "f-ktw1"})
        ),
        node("d-x", "ghost-01", json!({"rack_id": "rk-1"})),
    ])
}

fn inventory_device(name: &str, group: &str, address: &str) -> rsim_inventory::Device {
    rsim_inventory::Device {
        name: name.into(),
        group: group.into(),
        address: address.into(),
        site: None,
        location: None,
        console_site: None,
        other_names: Vec::new(),
        settings: Settings::default(),
    }
}

fn group(name: &str, vendor: &str, import_sites: Option<ImportSites>) -> Change {
    Change::PutGroup(Group {
        name: name.into(),
        vendor: vendor.into(),
        description: None,
        settings: Settings {
            import_sites,
            ..Settings::default()
        },
    })
}

/// The groups, the Infrahub device and the devices of the network. The
/// devices match `devices()` by the address, the name or the first label of
/// the name.
fn base(import_sites: Option<ImportSites>) -> Vec<Change> {
    let mut out = vec![
        group("net", "vyos", None),
        group("sot", "infrahub", import_sites),
        Change::PutDevice(inventory_device(IH, "sot", "https://192.0.2.30")),
    ];
    for (name, address) in [
        ("core-sw", "ssh://192.0.2.11:22"),
        ("fw-01", "192.0.2.50"),
        ("edge-a.example.net", "edge-a.example.net"),
        ("edge-b", "192.0.2.60"),
        ("old-01", "192.0.2.70"),
    ] {
        out.push(Change::PutDevice(inventory_device(name, "net", address)));
    }
    out
}

fn ktw(source: &str) -> Site {
    Site {
        display_name: Some("KTW-1".into()),
        region: Some("EMEA".into()),
        region_code: Some("emea".into()),
        country: Some("Poland".into()),
        country_code: Some("pl".into()),
        timezone: Some("Europe/Warsaw".into()),
        metro: Some("Katowice".into()),
        metro_code: Some("ktw".into()),
        source: source.into(),
        ..Site::manual("ktw-1")
    }
}

fn fra(source: &str) -> Site {
    Site {
        display_name: Some("FRA-1".into()),
        country: Some("Germany".into()),
        country_code: Some("de".into()),
        source: source.into(),
        ..Site::manual("fra-1")
    }
}

/// The site and the location of each device of the inventory that has one.
async fn placed(db: &Db) -> BTreeMap<String, (Option<String>, Option<String>)> {
    db.load()
        .await
        .unwrap()
        .devices
        .into_iter()
        .filter(|d| d.site.is_some() || d.location.is_some())
        .map(|d| (d.name, (d.site, d.location)))
        .collect()
}

fn at(site: &str, location: &str) -> (Option<String>, Option<String>) {
    (Some(site.into()), Some(location.into()))
}

/// A source that gives the stored bytes of each section of an Infrahub
/// branch.
struct Fixed(BTreeMap<&'static str, Vec<u8>>);

impl Source for Fixed {
    fn vendor(&self) -> Vendor {
        Vendor::Infrahub
    }

    fn sections(&self, _: &Device) -> Vec<SectionSpec> {
        infrahub::sections("main")
    }

    fn fetch<'a>(&'a self, device: &'a Device, _: Timeouts) -> BoxFuture<'a, Vec<RawSection>> {
        Box::pin(async move {
            self.sections(device)
                .into_iter()
                .map(|spec| {
                    let empty: &[u8] = if spec.name == "meta" { b"{}" } else { b"[]" };
                    let bytes = self.0.get(spec.name).cloned();
                    RawSection {
                        result: Ok(bytes.unwrap_or_else(|| empty.to_vec())),
                        spec,
                    }
                })
                .collect()
        })
    }
}

/// A collector whose store has one snapshot of the Infrahub device with
/// the 2 sections, and the report of its cycle.
async fn collected(
    locations: &Value,
    devices: &Value,
) -> (tempfile::TempDir, Collector, CycleReport) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Keys::new([1; 32], [2; 32])).unwrap();
    let source = Fixed(BTreeMap::from([
        ("locations", locations.to_string().into_bytes()),
        ("devices", devices.to_string().into_bytes()),
    ]));
    let device = Device {
        id: IH.into(),
        vendor: Vendor::Infrahub,
        address: "https://192.0.2.30".into(),
        credential: IH.into(),
        site: None,
        capture_bgp: Default::default(),
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    };
    let mut c = Collector::new(
        store,
        Box::new(vec![device]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(1_795_420_800_000)),
    )
    .unwrap()
    .with_source(Arc::new(source));
    let report = c.run_cycle().await.unwrap();
    assert_eq!(report.collected, [IH]);
    assert!(report.failed.is_empty());
    (dir, c, report)
}

#[tokio::test]
async fn import_sites_off_writes_no_site_and_changes_no_device() {
    let Some(db) = test_database("infrahub_sync_off").await else {
        return;
    };
    let (_dir, c, report) = collected(&locations(), &devices()).await;
    for setting in [None, Some(ImportSites::Off)] {
        db.apply("tester", &base(setting)).await.unwrap();
        let before = db.load().await.unwrap();
        let out = infrahub_sync::import_collected(&db, c.store(), &before, &report.collected).await;
        assert!(out.is_empty(), "{setting:?}");
        assert!(db.sites().await.unwrap().is_empty());
        assert!(db.site_sources().await.unwrap().is_empty());
        assert_eq!(db.load().await.unwrap(), before);
    }
}

#[tokio::test]
async fn import_sites_on_writes_the_sites_of_2_trees_and_places_the_devices_in_one_version() {
    let Some(db) = test_database("infrahub_sync_on").await else {
        return;
    };
    let source = infrahub_site_source(IH);
    assert_eq!(
        db.apply("tester", &base(Some(ImportSites::On)))
            .await
            .unwrap(),
        1
    );
    let (_dir, c, report) = collected(&locations(), &devices()).await;
    let inventory = db.load().await.unwrap();
    let out = infrahub_sync::import_collected(&db, c.store(), &inventory, &report.collected).await;
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, IH);
    let first = out[0].1.as_ref().unwrap();
    assert_eq!(first.version, 2);
    let names = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        first.summary,
        Summary {
            sites: 2,
            placed: names(&["core-sw", "edge-a.example.net", "edge-b", "fw-01"]),
            kept: vec![],
            unmatched: 1,
            notes: vec![],
        }
    );

    assert_eq!(db.sites().await.unwrap(), [fra(&source), ktw(&source)]);
    let katowice = at("ktw-1", "Katowice, pl (Poland)");
    let frankfurt = at("fra-1", "de (Germany)");
    let all = BTreeMap::from([
        ("core-sw".to_string(), katowice.clone()),
        ("edge-a.example.net".to_string(), frankfurt.clone()),
        ("edge-b".to_string(), frankfurt),
        ("fw-01".to_string(), katowice),
    ]);
    assert_eq!(placed(&db).await, all);
    let sources = db.site_sources().await.unwrap();
    assert_eq!(sources.len(), 4);
    assert!(sources.values().all(|s| *s == source));

    // The 2 sites and the 4 devices are the audit records of one version.
    let audit = db.audit(100, None).await.unwrap().records;
    let import: Vec<_> = audit.iter().filter(|a| a.version == 2).collect();
    assert_eq!(import.len(), 6);
    assert!(import.iter().all(|a| a.actor == source));
    assert_eq!(audit.iter().map(|a| a.version).max(), Some(2));

    // The second import writes nothing.
    let after = db.load().await.unwrap();
    let out = infrahub_sync::import_collected(&db, c.store(), &after, &report.collected).await;
    let second = out[0].1.as_ref().unwrap();
    assert_eq!(second.version, 2);
    assert!(second.summary.placed.is_empty());
    assert_eq!(db.load().await.unwrap(), after);
    assert_eq!(
        db.audit(100, None).await.unwrap().records.len(),
        audit.len()
    );
}

#[tokio::test]
async fn a_device_with_a_manual_site_and_a_manual_site_stay_as_they_are() {
    let Some(db) = test_database("infrahub_sync_manual").await else {
        return;
    };
    let source = infrahub_site_source(IH);
    let mut manual = inventory_device("core-sw", "net", "ssh://192.0.2.11:22");
    manual.site = Some("ams".into());
    manual.location = Some("rack 4".into());
    let campus = Site {
        display_name: Some("Katowice campus".into()),
        ..Site::manual("ktw-1")
    };
    let mut changes = base(Some(ImportSites::On));
    changes.push(Change::PutDevice(manual.clone()));
    changes.push(Change::PutSite(campus.clone()));
    db.apply("tester", &changes).await.unwrap();

    let (_dir, c, _) = collected(&locations(), &devices()).await;
    let report = infrahub_sync::import(&db, c.store(), IH).await.unwrap();
    assert_eq!(report.summary.kept, ["core-sw"]);
    assert_eq!(
        report.summary.placed,
        ["edge-a.example.net", "edge-b", "fw-01"]
    );
    let inventory = db.load().await.unwrap();
    assert!(inventory.devices.contains(&manual));
    let sources = db.site_sources().await.unwrap();
    assert_eq!(sources["core-sw"], SITE_SOURCE_MANUAL);
    assert_eq!(sources["fw-01"], source);
    assert_eq!(db.sites().await.unwrap(), [fra(&source), campus]);
}

#[tokio::test]
async fn a_name_that_matches_in_2_sites_places_no_device() {
    let Some(db) = test_database("infrahub_sync_ambiguous").await else {
        return;
    };
    let mut changes = vec![
        group("net", "vyos", None),
        group("sot", "infrahub", Some(ImportSites::On)),
        Change::PutDevice(inventory_device(IH, "sot", "https://192.0.2.30")),
    ];
    for name in [
        "leaf-01",
        "edge-a.fra.example.net",
        "edge-a.ktw.example.net",
    ] {
        changes.push(Change::PutDevice(inventory_device(name, "net", name)));
    }
    db.apply("tester", &changes).await.unwrap();
    let devices = json!([
        node("d-leaf1", "leaf-01", json!({"rack_id": "rk-1"})),
        node("d-leaf2", "leaf-01", json!({"rack_id": "l-r1"})),
        node("dev-a", "edge-a", json!({"rack_id": "l-r1"})),
    ]);
    let report = infrahub_sync::apply(&db, IH, &locations(), &devices)
        .await
        .unwrap();
    assert_eq!(
        report.summary,
        Summary {
            sites: 2,
            placed: vec![],
            kept: vec![],
            unmatched: 0,
            notes: vec![
                "the Infrahub device edge-a matches the inventory devices \
                 edge-a.fra.example.net and edge-a.ktw.example.net by its short name"
                    .to_string(),
                "the Infrahub devices d-leaf1 and d-leaf2 match the inventory device leaf-01 \
                 by their name"
                    .to_string(),
            ],
        }
    );
    assert!(placed(&db).await.is_empty());
    assert!(db.site_sources().await.unwrap().is_empty());
    assert_eq!(db.sites().await.unwrap().len(), 2);
}

#[tokio::test]
async fn an_import_on_request_reads_the_newest_snapshot_with_the_setting_off() {
    let Some(db) = test_database("infrahub_sync_request").await else {
        return;
    };
    db.apply("tester", &base(None)).await.unwrap();
    let (_dir, c, _) = collected(&locations(), &devices()).await;
    let report = infrahub_sync::import(&db, c.store(), IH).await.unwrap();
    assert_eq!(report.summary.placed.len(), 4);
    assert_eq!(db.sites().await.unwrap().len(), 2);
    let e = infrahub_sync::import(&db, c.store(), "core-sw")
        .await
        .unwrap_err();
    assert_eq!(e, "no device core-sw in the snapshot");
}

#[test]
fn the_address_wins_over_the_name_and_a_loop_of_parents_or_of_hosts_ends() {
    let locations = json!([
        loc("a", "site", "A", "a", Some("b")),
        loc("b", "metro", "B", "b", Some("a")),
    ]);
    let devices = json!([
        node(
            "x",
            "leaf-01",
            json!({"primary_address": "192.0.2.11/32", "rack_id": "a"})
        ),
        node("y", "core-sw", json!({"rack_id": "a"})),
        node("h1", "vm-1", json!({"hosting_device_id": "h2"})),
        node("h2", "vm-2", json!({"hosting_device_id": "h1"})),
    ]);
    let inventory = [
        inventory_device("core-sw", "net", "192.0.2.11"),
        inventory_device("vm-1", "net", "192.0.2.12"),
    ];
    let none = BTreeMap::new();
    let plan = infrahub_sync::plan(IH, &locations, &devices, &inventory, &none);
    let source = infrahub_site_source(IH);
    let site = Site {
        display_name: Some("A".into()),
        metro: Some("B".into()),
        metro_code: Some("b".into()),
        source: source.clone(),
        ..Site::manual("a")
    };
    assert_eq!(
        plan.changes,
        [
            Change::PutSite(site),
            Change::PlaceDevice {
                device: "core-sw".into(),
                site: "a".into(),
                location: Some("B".into()),
                source,
            },
        ]
    );
    assert_eq!(
        plan.summary,
        Summary {
            sites: 1,
            placed: vec!["core-sw".into()],
            kept: vec![],
            unmatched: 2,
            notes: vec![],
        }
    );
}

#[test]
fn a_duplicate_device_id_cannot_assign_a_site() {
    let inventory = [inventory_device("leaf", "net", "192.0.2.11")];
    let mut rows = vec![
        node("x", "leaf", json!({"rack_id":"rk-1"})),
        node("x", "leaf", json!({"rack_id":"l-r1"})),
    ];
    for _ in 0..2 {
        let plan =
            infrahub_sync::plan(IH, &locations(), &json!(rows), &inventory, &BTreeMap::new());
        assert!(plan.summary.placed.is_empty());
        assert!(
            plan.summary
                .notes
                .iter()
                .any(|n| n.contains("duplicate Infrahub device ID x"))
        );
        rows.reverse();
    }
}
