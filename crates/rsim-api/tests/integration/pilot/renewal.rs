//! Only the empty estate and its real TLS client are needed for a lease
//! rollover. The 30-second clock is the production suspend-aware clock.
use super::*;
use std::time::Duration;

async fn prepare(site: &Site, log: &Journal) -> (Arc<Twins>, Lease) {
    let live = super::super::open(site, log, 20, PinKind::Read).await;
    let lease = live.pin.lease().clone();
    let pair = Arc::new(Twins::default());
    pair.preload(live.pin, live.store, live.access)
        .await
        .unwrap();
    (pair, lease)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "uses the isolated PostgreSQL 17 runtime fixture and the real lease clock"]
async fn uninterrupted_authenticated_reads_during_renewal() {
    let (site, mut log, owner) = Owner::enroll().await;
    let api = Api::new(&site.api).await;
    let cookie = api
        .authenticate(
            &site,
            &mut log,
            "auth/login",
            json!({"name":"owner-a","password":owner.password}),
            None,
        )
        .await
        .unwrap();
    let (pair, old) = prepare(&site, &log).await;
    api.service
        .install_reader(&api.lease, &log, None, &old, pair)
        .await
        .unwrap();
    let read = || api.request("twins/status", Value::Null, Some(&cookie), 200);
    let (_, status, expected) = read().await;
    assert_eq!(
        status,
        json!({"current":null,"previous":null,"newest":null,"stale":false})
    );
    api.denied(None).await;
    tokio::time::timeout(Duration::from_secs(35), async {
        while !old.renewal_due().unwrap() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let (next, fresh) = prepare(&site, &log).await;
    assert_ne!(fresh.lease_id(), old.lease_id());
    assert!(old.tuple() == fresh.tuple());
    assert_eq!(read().await.2, expected);
    // Keep requests contiguous over the handoff. No retries or gap between
    // calls. A single refused or interrupted response fails the case.
    let requests = async {
        for _ in 0..4 {
            assert_eq!(read().await.2, expected);
        }
    };
    let rollover = async {
        tokio::task::yield_now().await;
        api.service
            .install_reader(&api.lease, &log, Some(&old), &fresh, next)
            .await
            .unwrap();
    };
    tokio::join!(requests, rollover);
    assert!(old.check().is_err());
    fresh.check().unwrap();
    assert_eq!(read().await.2, expected);
    api.denied(None).await;
    api.service.retire_reader(&api.lease);
    assert!(fresh.check().is_err());
    site.wait_unpinned().await;
}
