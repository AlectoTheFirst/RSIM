//! An unavailable optional API, a dropped read and an empty collection
//! carry different evidence even when no current profiles are usable.

use super::*;

#[tokio::test(start_paused = true)]
async fn site_profile_absence_clears_the_binding_without_claiming_an_empty_read() {
    let device = site("site-a");
    let mut e = env(vec![device], Limits::default());
    let path = "/proxy/network/api/s/default/rest/portconf";
    let good = fixture("unifi/portconf.json");
    let empty = br#"{"meta":{"rc":"ok"},"data":[]}"#;
    let read = |s: &Snapshot| {
        s.devices["site-a"]
            .section("port_profiles")
            .unwrap()
            .clone()
    };
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let pin = latest(&e);
    let profile = read(&pin);
    assert_eq!(profile.command, path);
    assert_eq!(profile.status, SectionStatus::Fresh);
    let clients = table("clients").unwrap();
    let initial = rows(&e, clients, "site-a");
    assert!(!initial.is_empty());
    let unavailable = Err(TransportError::NotFound("HTTP 404".into()));
    for (index, response) in [
        Err(TransportError::Timeout),
        unavailable,
        Ok(empty.to_vec()),
        Ok(good.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        e.t.clear_log();
        e.t.reply("site-a", path, response);
        tokio::time::advance(Duration::from_secs(65)).await;
        let report = e.c.run_cycle().await.unwrap();
        assert!(report.snapshot.is_some(), "{report:?}");
        assert!(e.t.log().contains(&("site-a".into(), path.into())));
        let snap = latest(&e);
        let entry = read(&snap);
        assert_eq!(
            snap.devices["site-a"].section("clients").unwrap().status,
            SectionStatus::Fresh
        );
        assert_eq!(rows(&e, clients, "site-a"), initial);
        match index {
            0 => {
                assert!(matches!(entry.status, SectionStatus::Old { .. }));
                assert_eq!(
                    (entry.blob, entry.collected_at),
                    (profile.blob, profile.collected_at)
                );
            }
            1 => {
                assert!(matches!(entry.status, SectionStatus::Absent { .. }));
                assert_eq!((entry.blob, entry.change_hash), (None, None));
            }
            _ => {
                assert_eq!(entry.status, SectionStatus::Fresh);
                assert!(entry.collected_at > profile.collected_at);
                assert_eq!(
                    e.c.store().read_blob(&entry.blob.unwrap()).unwrap(),
                    if index == 2 {
                        empty.as_slice()
                    } else {
                        good.as_slice()
                    }
                );
            }
        }
        assert_eq!(
            e.c.store().read_blob(&read(&pin).blob.unwrap()).unwrap(),
            good
        );
    }
}
