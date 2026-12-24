use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_inventory::{
    audit::{
        self, ActorId, Decision, Delivery, KeyUse, Kind, Outcome, Receiver, Record, Request, Stream,
    },
    security::{Digest, InstallationId, OperationId},
};
use tokio_postgres::Client;

struct Sink(Ed25519KeyPair);
impl Receiver for Sink {
    async fn submit(&mut self, record: &Record) -> audit::Result<[u8; 64]> {
        Ok(self
            .0
            .sign(&record.receipt_message())
            .as_ref()
            .try_into()
            .unwrap())
    }
}

pub async fn delivery(mut api: Client, mut audit_client: Client, admin: &Client) {
    let site = InstallationId([1; 16]);
    let request = Request::new(Decision {
        operation: OperationId([20; 16]),
        actor: ActorId([21; 16]),
        delegation: None,
        resource: Digest([22; 32]),
        action: 1,
        permission: 2,
        reason: 0,
        outcomes: 1,
        key: Some(KeyUse {
            purpose: 1,
            version: 1,
        }),
    })
    .unwrap();
    let receipt = audit::reserve_audit(&mut api, site, &request)
        .await
        .unwrap();
    assert_eq!(audit::pending(&api, site, None).await.unwrap().len(), 1);
    let outcome = Outcome::new(Kind::Completed, 0).unwrap();
    audit::finish_action(
        api.transaction().await.unwrap(),
        receipt.reservation().unwrap(),
        &outcome,
    )
    .await
    .unwrap();
    assert!(audit::pending(&api, site, None).await.unwrap().is_empty());
    let activity = Stream::Activity;
    let state = audit::progress(&api, site, activity).await.unwrap();
    let count = (state.tail - state.acknowledged) as usize;
    assert!(count >= 2);
    let signer = Ed25519KeyPair::generate().unwrap();
    let key = signer.public_key().as_ref().try_into().unwrap();
    let mut wrong = Delivery::new(site, key, Sink(Ed25519KeyPair::generate().unwrap()));
    assert_eq!(
        wrong.deliver(&mut audit_client, activity, 64).await,
        Err(audit::Error::Integrity)
    );
    assert_eq!(
        audit::progress(&api, site, activity)
            .await
            .unwrap()
            .acknowledged,
        state.acknowledged
    );
    let mut worker = Delivery::new(site, key, Sink(signer));
    assert_eq!(
        worker
            .deliver(&mut audit_client, activity, 64)
            .await
            .unwrap(),
        count
    );
    assert_eq!(
        worker
            .deliver(&mut audit_client, activity, 64)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        worker
            .deliver(&mut audit_client, Stream::Denial, 64)
            .await
            .unwrap(),
        1
    );
    admin
        .batch_execute(
            "UPDATE audit_cursors SET last_confirmed=clock_timestamp()-interval '61 minutes'",
        )
        .await
        .unwrap();
    assert!(matches!(
        audit::reserve_audit(&mut api, site, &request).await,
        Err(audit::Error::Stale)
    ));
    println!(
        "E08 authenticated deliveries {count}, invalid receipts accepted 0, expired admissions 0"
    );
}
