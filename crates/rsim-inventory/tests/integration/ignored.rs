//! The SQL tests of the ignored devices. They need `RSIM_TEST_DATABASE_URL`;
//! with it unset they print that they are skipped and pass.

use rsim_inventory::{Action, Change, Error, test_database};

#[tokio::test]
async fn an_ignored_device_keeps_its_user_and_each_add_and_remove_has_an_audit_record() {
    let Some(db) = test_database("ignored_devices").await else {
        return;
    };
    assert!(db.ignored_devices().await.unwrap().is_empty());
    let ignore = |name: &str| Change::IgnoreDevice(name.into());
    let stop = |name: &str| Change::StopIgnoringDevice(name.into());

    assert_eq!(db.apply("ana", &[ignore("ap-7")]).await.unwrap(), 1);
    assert_eq!(db.apply("ben", &[ignore("cam-2")]).await.unwrap(), 2);
    let list = db.ignored_devices().await.unwrap();
    let names: Vec<(&str, &str)> = list
        .iter()
        .map(|d| (d.name.as_str(), d.actor.as_str()))
        .collect();
    assert_eq!(names, [("ap-7", "ana"), ("cam-2", "ben")]);
    assert!(list.iter().all(|d| d.at.ends_with('Z') && d.at.len() == 27));
    let record = &db.audit(1, None).await.unwrap().records[0];
    assert_eq!(
        (
            record.kind.as_str(),
            record.key.as_str(),
            record.action,
            record.actor.as_str()
        ),
        ("ignored_device", "cam-2", Action::Create, "ben")
    );
    assert_eq!(
        record.new,
        Some(serde_json::json!({"name": "cam-2", "actor": "ben"}))
    );

    // A second ignore of a name writes nothing and keeps the first user.
    assert_eq!(db.apply("ben", &[ignore("ap-7")]).await.unwrap(), 2);
    assert_eq!(db.ignored_devices().await.unwrap()[0].actor, "ana");

    assert_eq!(db.apply("ben", &[stop("ap-7")]).await.unwrap(), 3);
    let record = &db.audit(1, None).await.unwrap().records[0];
    assert_eq!(
        (
            record.kind.as_str(),
            record.key.as_str(),
            record.action,
            record.actor.as_str()
        ),
        ("ignored_device", "ap-7", Action::Delete, "ben")
    );
    assert_eq!(
        record.old,
        Some(serde_json::json!({"name": "ap-7", "actor": "ana"}))
    );
    assert_eq!(db.ignored_devices().await.unwrap().len(), 1);

    assert!(matches!(
        db.apply("ben", &[stop("ap-7")]).await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        db.apply("ben", &[ignore("a b")]).await,
        Err(Error::Invalid(_))
    ));
    assert!(db.load().await.unwrap().devices.is_empty());
}
