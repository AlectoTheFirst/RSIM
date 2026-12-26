//! Standalone writers shut down their executor as soon as the job returns.
use super::*;

async fn count(site: &Site) -> i64 {
    site.admin
        .query_one("SELECT count(*) FROM graph_pins WHERE kind='publish'", &[])
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 role fixture and installed decoder"]
async fn one_shot_writer_releases_before_return() {
    let (site, journal, _owner) = Owner::enroll().await;
    for (boot, expected) in [(31, Ok(())), (32, Err(Fault::Forbidden))] {
        let live = open(&site, &journal, boot, PinKind::Publish).await;
        let result = live
            .run_pinned(async |holder| {
                assert_eq!(holder.pin.kind(), PinKind::Publish);
                assert_eq!(count(&site).await, 1);
                expected
            })
            .await;
        assert_eq!(result, expected);
        assert_eq!(count(&site).await, 0);
    }
    let live = open(&site, &journal, 33, PinKind::Publish).await;
    let retained = live
        .run_pinned(async |holder| Ok(holder.pin.clone()))
        .await
        .unwrap();
    assert_eq!(count(&site).await, 1);
    retained.release().await.unwrap();
    assert_eq!(count(&site).await, 0);
}
