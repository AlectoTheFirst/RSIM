//! An old read must not erase the next browser session. Exercise the
//! independent challenge and the cookie-bearing data path separately.
use super::*;
use rsim_store::codec::cbor::Decoder;

async fn access(
    site: &Site,
    log: &mut Journal,
    cookie: &str,
    request: &Value,
    status: u64,
) -> Value {
    let mut wire = Encoder(Vec::new());
    wire.record(70, 8);
    wire.bytes(&[28; 32]);
    wire.uint(20);
    wire.bytes(b"https://pilot.example");
    wire.bytes(&serde_json::to_vec(request).unwrap());
    wire.bytes(
        cookie
            .strip_prefix("__Host-rsim_session=")
            .unwrap()
            .as_bytes(),
    );
    wire.bytes(&[51; 32]);
    let input = Zeroizing::new(wire.finish().unwrap());
    let reply = installation::channel::exchange(&site.authority, log, &input)
        .await
        .unwrap();
    let mut d = Decoder::new(&reply).unwrap();
    d.record(71, 5).unwrap();
    assert_eq!(d.fixed::<32>().unwrap(), [51; 32]);
    assert_eq!(d.uint().unwrap(), status);
    let bytes = d.bytes(15000).unwrap();
    d.finish().unwrap();
    if status == 200 {
        serde_json::from_slice(bytes).unwrap()
    } else {
        assert!(bytes.is_empty());
        Value::Null
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "uses the isolated PostgreSQL 17 runtime fixture and installed decoder"]
async fn stale_cookie_cannot_erase_the_new_login() {
    let (site, mut log, owner) = Owner::enroll().await;
    let api = Api::new(&site.api).await;
    let old = api
        .authenticate(
            &site,
            &mut log,
            "auth/login",
            json!({"name":"owner-a","password":owner.password}),
            None,
        )
        .await
        .unwrap();
    let mut attempt =
        json!({"intent":{"operation":"login","account":"owner-a"},"password":owner.password});
    access(&site, &mut log, &old, &attempt, 403).await;
    api.authenticate(&site, &mut log, "auth/logout", Value::Null, Some(&old))
        .await;
    let challenge = access(&site, &mut log, &old, &attempt, 200).await;
    attempt["response"] = json!({"attempt":challenge["attempt"]});
    let fresh = access(&site, &mut log, &old, &attempt, 200).await;
    let new = Zeroizing::new(format!(
        "__Host-rsim_session={}",
        fresh["session"].as_str().unwrap()
    ));
    assert!(old.as_str() != new.as_str());
    api.load(&site, &log, 20).await;
    // The test client's header checks reject any Set-Cookie on data replies.
    api.denied(Some(&old)).await;
    api.request("twins/status", Value::Null, Some(&new), 200)
        .await;
    api.retire();
    site.wait_unpinned().await;
}
