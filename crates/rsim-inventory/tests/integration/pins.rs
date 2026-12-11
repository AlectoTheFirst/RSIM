//! The SQL tests of the scope `rsim.inventory.pins` and the requests of a
//! pin replacement. They need `RSIM_TEST_DATABASE_URL`; with it unset they
//! print that they are skipped and pass.

use rsim_inventory::{
    Change, Device, Error, Group, SCOPE_INVENTORY_PINS, SCOPES, Settings, TIER_ADMIN,
    TIER_CHANGE_ASSESSOR, TIER_SRE, TIER_SUPERUSER, test_database,
};

fn group(name: &str, vendor: &str) -> Change {
    Change::PutGroup(Group {
        name: name.into(),
        vendor: vendor.into(),
        description: None,
        settings: Settings::default(),
    })
}

fn device(name: &str, group: &str) -> Change {
    Change::PutDevice(Device {
        name: name.into(),
        group: group.into(),
        address: "192.0.2.1".into(),
        site: None,
        location: None,
        console_site: None,
        other_names: Vec::new(),
        settings: Settings::default(),
    })
}

#[tokio::test]
async fn the_tiers_admin_superuser_change_assessor_and_sre_have_the_scope_pins() {
    let Some(db) = test_database("pins_scope").await else {
        return;
    };
    let tiers = db.tiers().await.unwrap();
    let holders: Vec<&str> = tiers
        .iter()
        .filter(|t| t.scopes.iter().any(|s| s == SCOPE_INVENTORY_PINS))
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(
        holders,
        [TIER_ADMIN, TIER_SUPERUSER, TIER_CHANGE_ASSESSOR, TIER_SRE]
    );
    for t in &tiers {
        let ordered: Vec<&str> = SCOPES
            .iter()
            .copied()
            .filter(|s| t.scopes.iter().any(|x| x == s))
            .collect();
        assert_eq!(t.scopes, ordered, "{}", t.name);
    }
}

#[tokio::test]
async fn a_pin_replacement_request_is_taken_once_and_needs_an_ssh_device() {
    let Some(db) = test_database("pins_requests").await else {
        return;
    };
    db.apply(
        "tester",
        &[
            group("core", "vyos"),
            group("sites", "unifi"),
            device("r1", "core"),
            device("r2", "core"),
            device("u1", "sites"),
        ],
    )
    .await
    .unwrap();
    let wake = std::sync::Arc::new(tokio::sync::Notify::new());
    let listener = db.listen_collect(wake.clone());
    let wait = || tokio::time::timeout(std::time::Duration::from_secs(10), wake.notified());
    wait().await.expect("the listener connects");
    db.request_pin_replacement("tester", "r2").await.unwrap();
    db.request_pin_replacement("tester", "r1").await.unwrap();
    db.request_pin_replacement("tester", "r1").await.unwrap();
    wait().await.expect("the notification wakes the listener");
    assert_eq!(
        db.take_pin_replacement_requests().await.unwrap(),
        ["r1", "r2"]
    );
    assert!(db.take_pin_replacement_requests().await.unwrap().is_empty());
    let e = db
        .request_pin_replacement("tester", "u1")
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e:?}");
    let e = db
        .request_pin_replacement("tester", "r9")
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e:?}");
    listener.abort();
}
