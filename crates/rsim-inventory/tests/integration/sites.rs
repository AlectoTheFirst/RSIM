//! The SQL tests of the sites, the source of the site of a device and the
//! requests of a site import. They need `RSIM_TEST_DATABASE_URL`; with it
//! unset they print that they are skipped and pass.

use std::collections::BTreeMap;

use rsim_inventory::{
    Action, Change, Db, Device, Error, Group, MIGRATIONS, SITE_SOURCE_MANUAL, Settings, Site,
    infrahub_site_source, test_database,
};

fn group(name: &str, vendor: &str) -> Change {
    Change::PutGroup(Group {
        name: name.into(),
        vendor: vendor.into(),
        description: None,
        settings: Settings::default(),
    })
}

fn device(name: &str, group: &str, site: Option<&str>) -> Device {
    Device {
        name: name.into(),
        group: group.into(),
        address: "192.0.2.1".into(),
        site: site.map(str::to_string),
        location: None,
        console_site: None,
        other_names: Vec::new(),
        settings: Settings::default(),
    }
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

fn place(device: &str, site: &str, source: &str) -> Change {
    Change::PlaceDevice {
        device: device.into(),
        site: site.into(),
        location: Some("Katowice, pl (Poland)".into()),
        source: source.into(),
    }
}

async fn sources(db: &Db) -> BTreeMap<String, String> {
    db.site_sources().await.unwrap()
}

#[tokio::test]
async fn a_site_is_stored_and_an_import_does_not_replace_a_site_of_another_source() {
    let Some(db) = test_database("sites_stored").await else {
        return;
    };
    let ih = infrahub_site_source("ih");
    assert!(db.sites().await.unwrap().is_empty());
    let put = Change::PutSite;
    assert_eq!(db.apply(&ih, &[put(ktw(&ih))]).await.unwrap(), 1);
    assert_eq!(db.sites().await.unwrap(), [ktw(&ih)]);
    assert_eq!(db.apply(&ih, &[put(ktw(&ih))]).await.unwrap(), 1);
    let last = &db.audit(1, None).await.unwrap().records[0];
    assert_eq!(
        (
            last.kind.as_str(),
            last.key.as_str(),
            last.action,
            last.actor.as_str()
        ),
        ("site", "ktw-1", Action::Create, ih.as_str())
    );

    // An import of another Infrahub device writes nothing.
    let other = infrahub_site_source("other");
    let mut theirs = ktw(&other);
    theirs.metro = Some("Krakow".into());
    assert_eq!(db.apply(&other, &[put(theirs)]).await.unwrap(), 1);
    assert_eq!(db.sites().await.unwrap(), [ktw(&ih)]);

    // A manual site replaces the imported site, and the import then
    // writes nothing.
    let mut manual = ktw(SITE_SOURCE_MANUAL);
    manual.display_name = Some("Katowice 1".into());
    assert_eq!(db.apply("tester", &[put(manual.clone())]).await.unwrap(), 2);
    assert_eq!(db.apply(&ih, &[put(ktw(&ih))]).await.unwrap(), 2);
    assert_eq!(db.sites().await.unwrap(), [manual]);

    for (name, source) in [("a b", "manual"), ("a/b", "manual"), ("", "manual")] {
        let bad = Site {
            source: source.into(),
            ..Site::manual(name)
        };
        let e = db.apply("tester", &[put(bad)]).await.unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{name:?}: {e:?}");
    }
    for source in ["", "netbox:x", "infrahub:", "infrahub:a b"] {
        let bad = Site {
            source: source.into(),
            ..Site::manual("x")
        };
        let e = db.apply("tester", &[put(bad)]).await.unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{source:?}: {e:?}");
    }

    let delete = |name: &str| Change::DeleteSite(name.into());
    assert_eq!(db.apply("tester", &[delete("ktw-1")]).await.unwrap(), 3);
    assert!(db.sites().await.unwrap().is_empty());
    let last = &db.audit(1, None).await.unwrap().records[0];
    assert_eq!((last.kind.as_str(), last.action), ("site", Action::Delete));
    let e = db.apply("tester", &[delete("ktw-1")]).await.unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e:?}");
}

#[tokio::test]
async fn a_placement_writes_a_device_with_no_site_or_with_the_source_of_the_placement() {
    let Some(db) = test_database("sites_placement").await else {
        return;
    };
    let ih = infrahub_site_source("ih");
    let other = infrahub_site_source("other");
    db.apply(
        "tester",
        &[
            group("core", "vyos"),
            Change::PutDevice(device("r1", "core", None)),
            Change::PutDevice(device("r2", "core", Some("ams"))),
        ],
    )
    .await
    .unwrap();
    let manual = BTreeMap::from([("r2".to_string(), SITE_SOURCE_MANUAL.to_string())]);
    assert_eq!(sources(&db).await, manual);

    // The device with no site takes the placement, and the device with a
    // manual site and a device that is not in the inventory do not.
    let all = [
        place("r1", "ktw-1", &ih),
        place("r2", "ktw-1", &ih),
        place("r9", "ktw-1", &ih),
    ];
    assert_eq!(db.apply(&ih, &all).await.unwrap(), 2);
    let inv = db.load().await.unwrap();
    assert_eq!(inv.devices[0].site.as_deref(), Some("ktw-1"));
    assert_eq!(
        inv.devices[0].location.as_deref(),
        Some("Katowice, pl (Poland)")
    );
    assert_eq!(inv.devices[1], device("r2", "core", Some("ams")));
    let mut placed = manual.clone();
    placed.insert("r1".into(), ih.clone());
    assert_eq!(sources(&db).await, placed);
    let page = db.audit(100, None).await.unwrap();
    let last = &page.records[0];
    assert_eq!(
        (
            last.kind.as_str(),
            last.key.as_str(),
            last.action,
            last.actor.as_str(),
            last.version
        ),
        ("device", "r1", Action::Update, ih.as_str(), 2)
    );
    assert_eq!(last.old.as_ref().unwrap()["site"], serde_json::Value::Null);
    assert_eq!(last.new.as_ref().unwrap()["site"], "ktw-1");
    assert_eq!(page.records.len(), 4);

    // The same placement writes nothing, the same source moves the device,
    // and another source does not.
    assert_eq!(db.apply(&ih, &all).await.unwrap(), 2);
    assert_eq!(
        db.apply(&other, &[place("r1", "fra-1", &other)])
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        db.apply(&ih, &[place("r1", "fra-1", &ih)]).await.unwrap(),
        3
    );
    assert_eq!(
        db.load().await.unwrap().devices[0].site.as_deref(),
        Some("fra-1")
    );

    // A put that keeps the site and the location keeps the source.
    let mut r1 = db.load().await.unwrap().devices[0].clone();
    r1.address = "192.0.2.7".into();
    assert_eq!(
        db.apply("tester", &[Change::PutDevice(r1.clone())])
            .await
            .unwrap(),
        4
    );
    assert_eq!(sources(&db).await, placed);

    // A put with another site makes the source manual, and the placement
    // then writes nothing.
    r1.site = Some("ams".into());
    db.apply("tester", &[Change::PutDevice(r1.clone())])
        .await
        .unwrap();
    assert_eq!(sources(&db).await["r1"], SITE_SOURCE_MANUAL);
    assert_eq!(db.apply(&ih, &all).await.unwrap(), 5);

    // A put with no site and no location removes the source, and the
    // device takes a placement again.
    r1.site = None;
    r1.location = None;
    db.apply("tester", &[Change::PutDevice(r1)]).await.unwrap();
    assert_eq!(sources(&db).await, manual);
    assert_eq!(db.apply(&ih, &all).await.unwrap(), 7);
    assert_eq!(sources(&db).await, placed);

    let e = db
        .apply("tester", &[place("r1", "ktw-1", SITE_SOURCE_MANUAL)])
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e:?}");
}

#[tokio::test]
async fn a_site_import_request_is_taken_once_and_needs_an_infrahub_device() {
    let Some(db) = test_database("sites_requests").await else {
        return;
    };
    db.apply(
        "tester",
        &[
            group("core", "vyos"),
            group("sot", "infrahub"),
            Change::PutDevice(device("r1", "core", None)),
            Change::PutDevice(device("ih", "sot", None)),
        ],
    )
    .await
    .unwrap();
    let wake = std::sync::Arc::new(tokio::sync::Notify::new());
    let listener = db.listen_collect(wake.clone());
    let wait = || tokio::time::timeout(std::time::Duration::from_secs(10), wake.notified());
    wait().await.expect("the listener connects");
    db.request_site_import("tester", "ih").await.unwrap();
    db.request_site_import("tester", "ih").await.unwrap();
    wait().await.expect("the notification wakes the listener");
    assert_eq!(db.take_site_import_requests().await.unwrap(), ["ih"]);
    assert!(db.take_site_import_requests().await.unwrap().is_empty());
    let e = db.request_site_import("tester", "r1").await.unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e:?}");
    let e = db.request_site_import("tester", "r9").await.unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e:?}");
    listener.abort();
}

#[tokio::test]
async fn the_migration_gives_the_source_manual_to_a_stored_site_or_location() {
    let Ok(url) = std::env::var(rsim_inventory::TEST_URL_VAR) else {
        eprintln!(
            "skipped sites_migration: {} is not set",
            rsim_inventory::TEST_URL_VAR
        );
        return;
    };
    let schema = format!("t_sites_migration_{}", std::process::id());
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    let mut config: tokio_postgres::Config = url.parse().unwrap();
    let admin = super::tls_client(config.clone(), &ca).await;
    admin
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}"
        ))
        .await
        .unwrap();
    config.options(format!("-c search_path={schema}"));
    let old = super::tls_client(config.clone(), &ca).await;
    old.batch_execute(
        "CREATE TABLE schema_migrations (
             version integer PRIMARY KEY,
             name text NOT NULL,
             applied_at timestamptz NOT NULL DEFAULT now()
         )",
    )
    .await
    .unwrap();
    for (version, name, sql) in MIGRATIONS.iter().filter(|m| m.0 < 14) {
        old.batch_execute(sql).await.unwrap();
        old.execute(
            "INSERT INTO schema_migrations (version, name) VALUES ($1, $2)",
            &[&(*version as i32), name],
        )
        .await
        .unwrap();
    }
    old.batch_execute(
        "INSERT INTO device_groups (name, vendor) VALUES ('core', 'vyos');
         INSERT INTO devices (name, device_group, address, site, location) VALUES
             ('r1', 'core', '192.0.2.1', 'ams', NULL),
             ('r2', 'core', '192.0.2.2', NULL, 'rack 4'),
             ('r3', 'core', '192.0.2.3', NULL, NULL)",
    )
    .await
    .unwrap();

    let db = Db::with_config(config, Some(&ca)).unwrap();
    let later: Vec<u32> = MIGRATIONS
        .iter()
        .map(|m| m.0)
        .filter(|v| *v >= 14)
        .collect();
    assert_eq!(db.migrate().await.unwrap(), later);
    let manual = |d: &str| (d.to_string(), SITE_SOURCE_MANUAL.to_string());
    assert_eq!(
        sources(&db).await,
        BTreeMap::from([manual("r1"), manual("r2")])
    );
}
